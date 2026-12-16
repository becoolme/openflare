//! Standalone container usage → `containers` in the cell report.
//!
//! The container agent writes cumulative counters to `<standalone dir>/usage.json`
//! (`of-container-agent` `standalone::usage`). This reader turns them into
//! per-window deltas; memory stays a gauge. cell-controller does not depend on the
//! agent crate, so [`UsageFile`] mirrors its JSON shape and the tests lock
//! both sides to the same fixture text.
//!
//! The reader's baseline is checkpointed with the reporter's report state so a
//! controller-only restart continues from the last sample. A pre-push failure
//! restores the snapshot, and an ambiguous push replays the pending report.
//!
//! Like `status.json`, `usage.json` is bounded: a file over [`MAX_USAGE_BYTES`]
//! is ignored (logged, never parsed), so a corrupt or hostile file cannot make
//! the controller allocate memory proportional to its size.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// File name the agent writes inside the standalone dir.
pub const USAGE_FILE: &str = "usage.json";
/// Hard cap on `usage.json`; larger files are ignored.
///
/// One instance is a few hundred bytes, so this holds far more than
/// [`MAX_CONTAINERS`] entries while keeping a bad file from exhausting memory.
pub const MAX_USAGE_BYTES: usize = 4 * 1024 * 1024;
/// 3 × the agent sampling interval; older files are not reported.
pub const STALE_AFTER_MS: i64 = 90_000;
/// Control-plane cap on `containers` per report.
pub const MAX_CONTAINERS: usize = 2000;
/// Control-plane caps on `volumes` per container entry and on a volume id.
pub const MAX_VOLUMES: usize = 64;
const MAX_VOLUME_ID_LEN: usize = 256;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ContainerUsageReport {
    pub container_id: String,
    pub team_id: String,
    pub instance: String,
    pub sampled_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu_seconds: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net_tx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blk_read_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blk_write_bytes: Option<u64>,
    /// Bytes used per data volume (a gauge). The control plane must accept
    /// this key before cells send it: its report schema is strict.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub volumes: Vec<VolumeUsageReport>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VolumeUsageReport {
    pub volume_id: String,
    pub used_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UsageFile {
    sampled_at_ms: i64,
    instances: Vec<UsageInstance>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UsageInstance {
    tenant_id: String,
    container_id: String,
    instance: String,
    docker_id: String,
    cpu_usage_ns: u64,
    memory_bytes: u64,
    #[serde(default)]
    memory_max_bytes: Option<u64>,
    net_rx_bytes: u64,
    net_tx_bytes: u64,
    blk_read_bytes: u64,
    blk_write_bytes: u64,
    #[serde(default)]
    volumes: Vec<VolumeUsageReport>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Counters {
    cpu_ns: u64,
    net_rx: u64,
    net_tx: u64,
    blk_read: u64,
    blk_write: u64,
}

/// Persisted container counter baseline. The controller stores this with the
/// report state so a controller-only restart does not lose the previous
/// sample and silently drop (or duplicate) a container usage window.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ContainerUsageState {
    #[serde(default)]
    last_sampled_at_ms: Option<i64>,
    #[serde(default)]
    baselines: BTreeMap<String, (String, Counters)>,
}

impl Counters {
    fn of(i: &UsageInstance) -> Self {
        Self {
            cpu_ns: i.cpu_usage_ns,
            net_rx: i.net_rx_bytes,
            net_tx: i.net_tx_bytes,
            blk_read: i.blk_read_bytes,
            blk_write: i.blk_write_bytes,
        }
    }

    /// True when any counter went backwards (container restarted in place).
    fn regressed_from(&self, base: &Counters) -> bool {
        self.cpu_ns < base.cpu_ns
            || self.net_rx < base.net_rx
            || self.net_tx < base.net_tx
            || self.blk_read < base.blk_read
            || self.blk_write < base.blk_write
    }
}

#[derive(Clone)]
pub struct ContainerUsageReader {
    dir: PathBuf,
    last_sampled_at_ms: Option<i64>,
    /// instance (Docker container name) → (docker id, last counters).
    baselines: BTreeMap<String, (String, Counters)>,
    /// (fnv1a hash, len) of the last `usage.json` bytes that failed to
    /// parse and were already warned about. A corrupt file re-read
    /// every tick warns once per distinct corrupt content, not once
    /// per tick; the parse-error metric still counts every failure.
    parse_error_warned: Option<(u64, usize)>,
}

impl ContainerUsageReader {
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            last_sampled_at_ms: None,
            baselines: BTreeMap::new(),
            parse_error_warned: None,
        }
    }

    pub(crate) fn snapshot_state(&self) -> ContainerUsageState {
        ContainerUsageState {
            last_sampled_at_ms: self.last_sampled_at_ms,
            baselines: self.baselines.clone(),
        }
    }

    pub(crate) fn restore_state(&mut self, state: ContainerUsageState) {
        self.last_sampled_at_ms = state.last_sampled_at_ms;
        self.baselines = state.baselines;
        self.parse_error_warned = None;
    }

    pub fn read(&mut self, now_ms: i64) -> Vec<ContainerUsageReport> {
        let Some(bytes) = read_usage_file(&self.dir.join(USAGE_FILE)) else {
            return Vec::new();
        };
        let file = match serde_json::from_slice::<UsageFile>(&bytes) {
            Ok(file) => file,
            Err(error) => {
                // A corrupt usage.json must not look like "no
                // containers": warn (once per distinct corrupt
                // content) and count every failed parse, mirroring
                // the open/read/oversize warnings in read_usage_file.
                crate::metrics::container_usage_parse_error();
                let signature = (fnv1a(&bytes), bytes.len());
                if self.parse_error_warned != Some(signature) {
                    self.parse_error_warned = Some(signature);
                    tracing::warn!(
                        error = %error,
                        bytes = bytes.len(),
                        "usage.json failed to parse; ignoring this tick"
                    );
                }
                return Vec::new();
            }
        };
        self.parse_error_warned = None;
        if self
            .last_sampled_at_ms
            .is_some_and(|last| file.sampled_at_ms <= last)
        {
            return Vec::new();
        }
        if now_ms - file.sampled_at_ms > STALE_AFTER_MS {
            return Vec::new();
        }
        self.last_sampled_at_ms = Some(file.sampled_at_ms);

        let mut next = BTreeMap::new();
        let mut out = Vec::with_capacity(file.instances.len().min(MAX_CONTAINERS));
        for inst in &file.instances {
            let cur = Counters::of(inst);
            let mut r = ContainerUsageReport {
                container_id: inst.container_id.clone(),
                team_id: inst.tenant_id.clone(),
                instance: inst.instance.clone(),
                sampled_at_ms: file.sampled_at_ms,
                cpu_seconds: None,
                memory_bytes: Some(inst.memory_bytes),
                memory_max_bytes: inst.memory_max_bytes,
                net_rx_bytes: None,
                net_tx_bytes: None,
                blk_read_bytes: None,
                blk_write_bytes: None,
                volumes: inst
                    .volumes
                    .iter()
                    .filter(|v| !v.volume_id.is_empty() && v.volume_id.len() <= MAX_VOLUME_ID_LEN)
                    .take(MAX_VOLUMES)
                    .cloned()
                    .collect(),
            };
            if let Some((docker_id, base)) = self.baselines.get(&inst.instance) {
                if *docker_id == inst.docker_id && !cur.regressed_from(base) {
                    r.cpu_seconds = Some((cur.cpu_ns - base.cpu_ns) as f64 / 1e9);
                    r.net_rx_bytes = Some(cur.net_rx - base.net_rx);
                    r.net_tx_bytes = Some(cur.net_tx - base.net_tx);
                    r.blk_read_bytes = Some(cur.blk_read - base.blk_read);
                    r.blk_write_bytes = Some(cur.blk_write - base.blk_write);
                }
            }
            next.insert(inst.instance.clone(), (inst.docker_id.clone(), cur));
            out.push(r);
        }
        self.baselines = next;
        if out.len() > MAX_CONTAINERS {
            tracing::warn!(
                total = out.len(),
                cap = MAX_CONTAINERS,
                "container usage truncated"
            );
            out.truncate(MAX_CONTAINERS);
        }
        out
    }
}

/// Deterministic FNV-1a hash for corrupt-content signatures (the
/// std hasher's random keys would make the signature thread-dependent).
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Read `usage.json` with a hard cap. Missing, unreadable, or oversize files
/// yield `None`; the caller treats every such case as "no usage this tick".
fn read_usage_file(path: &Path) -> Option<Vec<u8>> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!(error = %e, "usage.json open failed");
            return None;
        }
    };
    let mut bytes = Vec::new();
    if let Err(e) = file
        .take(MAX_USAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
    {
        tracing::warn!(error = %e, "usage.json read failed");
        return None;
    }
    if bytes.len() > MAX_USAGE_BYTES {
        tracing::warn!(cap = MAX_USAGE_BYTES, "usage.json too large; ignoring");
        return None;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verbatim from of-container-agent `usage_json_shape_is_stable`.
    const FIXTURE: &str = r#"{
  "sampledAtMs": 1700000000000,
  "instances": [
    {
      "tenantId": "t1",
      "containerId": "c1",
      "instance": "ofc-a",
      "dockerId": "abc123",
      "cpuUsageNs": 123456789,
      "memoryBytes": 4096,
      "memoryMaxBytes": 536870912,
      "netRxBytes": 110,
      "netTxBytes": 55,
      "blkReadBytes": 15,
      "blkWriteBytes": 27,
      "volumes": [
        {
          "volumeId": "vol_1",
          "usedBytes": 2048
        }
      ]
    },
    {
      "tenantId": "t1",
      "containerId": "c2",
      "instance": "ofc-b",
      "dockerId": "def456",
      "cpuUsageNs": 0,
      "memoryBytes": 0,
      "netRxBytes": 0,
      "netTxBytes": 0,
      "blkReadBytes": 0,
      "blkWriteBytes": 0
    }
  ]
}"#;

    fn file(at: i64, docker_id: &str, cpu: u64, net_rx: u64) -> String {
        format!(
            r#"{{"sampledAtMs":{at},"instances":[{{"tenantId":"t","containerId":"c","instance":"ofc-a","dockerId":"{docker_id}","cpuUsageNs":{cpu},"memoryBytes":100,"netRxBytes":{net_rx},"netTxBytes":20,"blkReadBytes":5,"blkWriteBytes":7}}]}}"#
        )
    }

    fn setup() -> (tempfile::TempDir, ContainerUsageReader) {
        let dir = tempfile::tempdir().unwrap();
        let reader = ContainerUsageReader::new(dir.path().to_path_buf());
        (dir, reader)
    }

    fn put(dir: &tempfile::TempDir, text: &str) {
        std::fs::write(dir.path().join(USAGE_FILE), text).unwrap();
    }

    #[test]
    fn first_read_emits_gauges_only() {
        let (dir, mut reader) = setup();
        put(&dir, FIXTURE);
        let out = reader.read(1_700_000_001_000);
        assert_eq!(out.len(), 2);
        let a = &out[0];
        assert_eq!(a.team_id, "t1");
        assert_eq!(a.container_id, "c1");
        assert_eq!(a.instance, "ofc-a");
        assert_eq!(a.sampled_at_ms, 1_700_000_000_000);
        assert_eq!(a.memory_bytes, Some(4096));
        assert_eq!(a.memory_max_bytes, Some(536_870_912));
        assert!(a.cpu_seconds.is_none() && a.net_rx_bytes.is_none());
        assert!(
            a.net_tx_bytes.is_none() && a.blk_read_bytes.is_none() && a.blk_write_bytes.is_none()
        );
        assert_eq!(out[1].memory_max_bytes, None);
        assert_eq!(
            a.volumes,
            vec![VolumeUsageReport {
                volume_id: "vol_1".into(),
                used_bytes: 2048,
            }]
        );
        assert!(out[1].volumes.is_empty());
        let json = serde_json::to_value(&out[1]).unwrap();
        assert!(
            json.get("volumes").is_none(),
            "empty volumes must be omitted"
        );
    }

    #[test]
    fn drops_invalid_volume_ids_and_caps_volumes() {
        let (dir, mut reader) = setup();
        let long = "v".repeat(MAX_VOLUME_ID_LEN + 1);
        let mut volumes = vec![
            format!(r#"{{"volumeId":"","usedBytes":1}}"#),
            format!(r#"{{"volumeId":"{long}","usedBytes":1}}"#),
        ];
        for i in 0..MAX_VOLUMES + 5 {
            volumes.push(format!(r#"{{"volumeId":"vol_{i}","usedBytes":{i}}}"#));
        }
        let text = file(1000, "d1", 0, 0).replace(
            r#""blkWriteBytes":7}"#,
            &format!(r#""blkWriteBytes":7,"volumes":[{}]}}"#, volumes.join(",")),
        );
        put(&dir, &text);
        let out = reader.read(1000);
        assert_eq!(out[0].volumes.len(), MAX_VOLUMES);
        assert_eq!(out[0].volumes[0].volume_id, "vol_0");
    }

    #[test]
    fn second_read_emits_deltas() {
        let (dir, mut reader) = setup();
        put(&dir, &file(1000, "d1", 1_000_000_000, 100));
        reader.read(1000);
        put(&dir, &file(2000, "d1", 3_000_000_000, 160));
        let out = reader.read(2000);
        assert_eq!(out[0].cpu_seconds, Some(2.0));
        assert_eq!(out[0].net_rx_bytes, Some(60));
        assert_eq!(out[0].net_tx_bytes, Some(0));
        assert_eq!(out[0].blk_read_bytes, Some(0));
        assert_eq!(out[0].blk_write_bytes, Some(0));
        assert_eq!(out[0].memory_bytes, Some(100));
    }

    #[test]
    fn restart_resets_baseline() {
        let (dir, mut reader) = setup();
        put(&dir, &file(1000, "d1", 5_000_000_000, 100));
        reader.read(1000);
        put(&dir, &file(2000, "d2", 1_000_000_000, 10));
        let out = reader.read(2000);
        assert!(out[0].cpu_seconds.is_none() && out[0].net_rx_bytes.is_none());
        assert_eq!(out[0].memory_bytes, Some(100));
        put(&dir, &file(3000, "d2", 2_500_000_000, 30));
        let out = reader.read(3000);
        assert_eq!(out[0].cpu_seconds, Some(1.5));
        assert_eq!(out[0].net_rx_bytes, Some(20));
    }

    #[test]
    fn counter_regression_resets_baseline() {
        let (dir, mut reader) = setup();
        put(&dir, &file(1000, "d1", 5_000_000_000, 100));
        reader.read(1000);
        put(&dir, &file(2000, "d1", 1_000_000_000, 100));
        let out = reader.read(2000);
        assert!(out[0].cpu_seconds.is_none());
        put(&dir, &file(3000, "d1", 2_000_000_000, 100));
        assert_eq!(reader.read(3000)[0].cpu_seconds, Some(1.0));
    }

    #[test]
    fn baseline_state_round_trips_through_json() {
        let (dir, mut reader) = setup();
        put(&dir, &file(1000, "d1", 5_000_000_000, 100));
        assert_eq!(reader.read(1000).len(), 1);
        let state = reader.snapshot_state();
        let json = serde_json::to_vec(&state).unwrap();
        let restored: ContainerUsageState = serde_json::from_slice(&json).unwrap();
        let mut restarted = ContainerUsageReader::new(dir.path().to_path_buf());
        restarted.restore_state(restored);
        put(&dir, &file(2000, "d1", 7_000_000_000, 160));
        let out = restarted.read(2000);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].cpu_seconds, Some(2.0));
        assert_eq!(out[0].net_rx_bytes, Some(60));
    }

    #[test]
    fn stale_usage_file_is_skipped() {
        let (dir, mut reader) = setup();
        put(&dir, &file(1000, "d1", 1, 1));
        assert_eq!(reader.read(1000).len(), 1);
        // Same sampledAtMs: nothing new.
        assert!(reader.read(2000).is_empty());
        // Too old.
        put(&dir, &file(2000, "d1", 2, 2));
        assert!(reader.read(2000 + STALE_AFTER_MS + 1).is_empty());
        // Boundary is inclusive-fresh.
        assert_eq!(reader.read(2000 + STALE_AFTER_MS).len(), 1);
    }

    #[test]
    fn corrupt_or_missing_file_yields_empty() {
        let (dir, mut reader) = setup();
        assert!(reader.read(1000).is_empty());
        put(&dir, r#"{"sampledAtMs": 1000, "instances": [{"tenan"#);
        assert!(reader.read(1000).is_empty());
        put(&dir, &file(1000, "d1", 1, 1));
        assert_eq!(reader.read(1000).len(), 1);
    }

    #[test]
    fn corrupt_usage_is_warned_once_per_distinct_content_and_recovers() {
        let (dir, mut reader) = setup();
        let corrupt = r#"{"sampledAtMs": 1000, "instances": [{"tenan"#;
        put(&dir, corrupt);
        assert!(reader.read(1000).is_empty());
        let warned = reader.parse_error_warned.expect("parse failure recorded");
        assert_eq!(warned.1, corrupt.len());
        assert_eq!(warned.0, fnv1a(corrupt.as_bytes()));

        // Same corrupt bytes again: still empty, signature unchanged
        // (the warn is sampled by content, not repeated per tick),
        // and the baseline is not poisoned.
        assert!(reader.read(2000).is_empty());
        assert_eq!(reader.parse_error_warned, Some(warned));
        assert_eq!(reader.last_sampled_at_ms, None);

        // Different corrupt content re-arms the warning signature.
        let corrupt2 = r#"{"sampledAtMs":"soon","instances":[]}"#;
        put(&dir, corrupt2);
        assert!(reader.read(3000).is_empty());
        assert_eq!(
            reader.parse_error_warned,
            Some((fnv1a(corrupt2.as_bytes()), corrupt2.len()))
        );

        // A valid file afterwards parses normally and clears the
        // signature (a later corruption warns again).
        put(&dir, &file(4000, "d1", 1, 1));
        assert_eq!(reader.read(4000).len(), 1);
        assert_eq!(reader.parse_error_warned, None);
    }

    #[test]
    fn oversize_usage_file_is_ignored() {
        let (dir, mut reader) = setup();
        // Valid JSON padded with JSON whitespace: this file would parse, so the
        // test exercises the size bound and not the parser's error path.
        let mut text = file(1000, "d1", 1, 1);
        text.push_str(&" ".repeat(MAX_USAGE_BYTES + 1 - text.len()));
        assert_eq!(text.len(), MAX_USAGE_BYTES + 1);
        put(&dir, &text);
        assert!(reader.read(1000).is_empty());

        // One byte under the cap is accepted.
        text.pop();
        assert_eq!(text.len(), MAX_USAGE_BYTES);
        put(&dir, &text);
        assert_eq!(reader.read(1000).len(), 1);
    }

    #[test]
    fn vanished_instances_drop_their_baseline() {
        let (dir, mut reader) = setup();
        put(&dir, &file(1000, "d1", 1_000_000_000, 1));
        reader.read(1000);
        put(&dir, r#"{"sampledAtMs":2000,"instances":[]}"#);
        assert!(reader.read(2000).is_empty());
        put(&dir, &file(3000, "d1", 2_000_000_000, 2));
        let out = reader.read(3000);
        assert!(out[0].cpu_seconds.is_none());
    }

    #[test]
    fn caps_at_max_containers() {
        let (dir, mut reader) = setup();
        let items: Vec<String> = (0..MAX_CONTAINERS + 5)
            .map(|i| {
                format!(
                    r#"{{"tenantId":"t","containerId":"c{i}","instance":"i{i}","dockerId":"d","cpuUsageNs":0,"memoryBytes":1,"netRxBytes":0,"netTxBytes":0,"blkReadBytes":0,"blkWriteBytes":0}}"#
                )
            })
            .collect();
        put(
            &dir,
            &format!(
                r#"{{"sampledAtMs":1000,"instances":[{}]}}"#,
                items.join(",")
            ),
        );
        assert_eq!(reader.read(1000).len(), MAX_CONTAINERS);
    }

    #[test]
    fn contract_shape() {
        let (dir, mut reader) = setup();
        put(&dir, FIXTURE);
        reader.read(1_700_000_000_000);
        put(&dir, &FIXTURE.replace("1700000000000", "1700000030000"));
        let out = reader.read(1_700_000_030_000);
        let v = serde_json::to_value(&out[0]).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut want = vec![
            "containerId",
            "teamId",
            "instance",
            "sampledAtMs",
            "cpuSeconds",
            "memoryBytes",
            "memoryMaxBytes",
            "netRxBytes",
            "netTxBytes",
            "blkReadBytes",
            "blkWriteBytes",
            "volumes",
        ];
        want.sort_unstable();
        assert_eq!(keys, want);
        // Optional fields are omitted, never null.
        let v = serde_json::to_value(&ContainerUsageReport {
            container_id: "c".into(),
            team_id: "t".into(),
            instance: "i".into(),
            sampled_at_ms: 1,
            cpu_seconds: None,
            memory_bytes: None,
            memory_max_bytes: None,
            net_rx_bytes: None,
            net_tx_bytes: None,
            blk_read_bytes: None,
            blk_write_bytes: None,
            volumes: vec![],
        })
        .unwrap();
        assert_eq!(v.as_object().unwrap().len(), 4);
    }
}
