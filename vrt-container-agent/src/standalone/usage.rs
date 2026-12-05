//! `<standalone.dir>/usage.json`: raw cumulative per-instance Docker stats,
//! sampled every [`USAGE_INTERVAL`]. Counters are not deltas; cell-controller
//! computes deltas when it reports to the control plane.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::docker::DockerApi;
use super::naming;

pub use super::docker::RawStats;

pub const USAGE_FILE: &str = "usage.json";
pub const USAGE_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UsageFile {
    pub sampled_at_ms: i64,
    pub instances: Vec<InstanceUsage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstanceUsage {
    pub tenant_id: String,
    pub container_id: String,
    /// Docker container name; equals `InstanceStatus.id` in `status.json`.
    pub instance: String,
    pub docker_id: String,
    pub cpu_usage_ns: u64,
    pub memory_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub memory_max_bytes: Option<u64>,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub blk_read_bytes: u64,
    pub blk_write_bytes: u64,
}

/// Sample every running standalone instance. An instance whose inspect or
/// stats call fails (or that vanished meanwhile) is skipped. `None` when the
/// Docker list itself fails: the caller must not overwrite `usage.json`, so the
/// old file ages out through the reader's staleness rule.
pub async fn sample_usage<D: DockerApi>(docker: &mut D, now_ms: i64) -> Option<UsageFile> {
    let listed = match docker.list_instances().await {
        Ok(listed) => listed,
        Err(error) => {
            tracing::warn!(%error, "usage: list instances failed; keeping previous usage.json");
            return None;
        }
    };
    let mut instances = Vec::new();
    for item in listed {
        if !item.running
            || item.labels.get(naming::LABEL_RUNNER).map(String::as_str)
                != Some(naming::RUNNER_VALUE)
        {
            continue;
        }
        let (Some(tenant_id), Some(container_id)) = (
            item.labels.get(naming::LABEL_TENANT),
            item.labels.get(naming::LABEL_CONTAINER),
        ) else {
            continue;
        };
        let memory_max_bytes = match docker.inspect(&item.name).await {
            Ok(Some(inspected)) => inspected.memory_max_bytes,
            Ok(None) => continue,
            Err(error) => {
                tracing::debug!(instance = %item.name, %error, "usage: inspect failed");
                continue;
            }
        };
        let stats = match docker.stats(&item.name).await {
            Ok(Some(stats)) => stats,
            Ok(None) => continue,
            Err(error) => {
                tracing::debug!(instance = %item.name, %error, "usage: stats failed");
                continue;
            }
        };
        instances.push(InstanceUsage {
            tenant_id: tenant_id.clone(),
            container_id: container_id.clone(),
            instance: item.name,
            docker_id: stats.docker_id,
            cpu_usage_ns: stats.cpu_usage_ns,
            memory_bytes: stats.memory_bytes,
            memory_max_bytes,
            net_rx_bytes: stats.net_rx_bytes,
            net_tx_bytes: stats.net_tx_bytes,
            blk_read_bytes: stats.blk_read_bytes,
            blk_write_bytes: stats.blk_write_bytes,
        });
    }
    Some(UsageFile {
        sampled_at_ms: now_ms,
        instances,
    })
}

/// Atomic (tmp + rename), 0600, like `status.json`.
pub fn write_usage(dir: &Path, file: &UsageFile) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(file).map_err(|error| error.to_string())?;
    vrt_securefs::atomic_write(&dir.join(USAGE_FILE), &bytes, 0o600)
        .map_err(|error| format!("usage.json write failed: {error}"))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or(0)
}

/// Sample and write forever; the caller drops the future to stop it.
pub async fn run_loop<D: DockerApi>(mut docker: D, dir: &Path) -> ! {
    loop {
        if let Some(file) = sample_usage(&mut docker, now_ms()).await {
            if let Err(error) = write_usage(dir, &file) {
                tracing::warn!(%error, "usage sampling write failed");
            }
        }
        tokio::time::sleep(USAGE_INTERVAL).await;
    }
}

#[cfg(test)]
mod tests {
    use super::super::docker::mock::{MockContainer, MockDocker};
    use super::super::docker::parse_stats;
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;

    fn container(runner: &str, running: bool, memory: u64) -> MockContainer {
        MockContainer {
            body: json!({
                "Labels": {
                    "openflare.runner": runner,
                    "openflare.tenant": "t1",
                    "openflare.container": "c1",
                },
                "HostConfig": { "Memory": memory },
            }),
            running,
            exit_code: 0,
            archives: vec![],
        }
    }

    fn raw(id: &str, cpu: u64) -> RawStats {
        RawStats {
            cpu_usage_ns: cpu,
            memory_bytes: 1000,
            net_rx_bytes: 1,
            net_tx_bytes: 2,
            blk_read_bytes: 3,
            blk_write_bytes: 4,
            docker_id: id.into(),
        }
    }

    #[test]
    fn parses_engine_stats_json() {
        let value = json!({
            "id": "abc123",
            "cpu_stats": { "cpu_usage": { "total_usage": 123456789u64 } },
            "memory_stats": { "usage": 4096, "limit": 8192 },
            "networks": {
                "eth0": { "rx_bytes": 100, "tx_bytes": 50 },
                "eth1": { "rx_bytes": 10, "tx_bytes": 5 },
            },
            "blkio_stats": { "io_service_bytes_recursive": null },
        });
        assert_eq!(
            parse_stats(&value),
            RawStats {
                cpu_usage_ns: 123456789,
                memory_bytes: 4096,
                net_rx_bytes: 110,
                net_tx_bytes: 55,
                blk_read_bytes: 0,
                blk_write_bytes: 0,
                docker_id: "abc123".into(),
            }
        );
    }

    #[test]
    fn parses_v1_blkio() {
        let value = json!({
            "id": "x",
            "blkio_stats": { "io_service_bytes_recursive": [
                { "major": 8, "minor": 0, "op": "Read", "value": 10 },
                { "major": 8, "minor": 0, "op": "Write", "value": 20 },
                { "major": 8, "minor": 16, "op": "Read", "value": 5 },
                { "major": 8, "minor": 16, "op": "Write", "value": 7 },
                { "major": 8, "minor": 0, "op": "Total", "value": 42 },
            ] },
        });
        let stats = parse_stats(&value);
        assert_eq!(stats.blk_read_bytes, 15);
        assert_eq!(stats.blk_write_bytes, 27);
    }

    #[tokio::test]
    async fn samples_only_running_standalone_instances() {
        let mut docker = MockDocker::default();
        {
            let mut state = docker.state();
            state
                .containers
                .insert("ofc-a".into(), container("standalone", true, 536870912));
            state
                .containers
                .insert("ofc-b".into(), container("other", true, 0));
            state
                .containers
                .insert("ofc-c".into(), container("standalone", false, 0));
            for name in ["ofc-a", "ofc-b", "ofc-c"] {
                state.stats.insert(name.into(), raw(name, 9));
            }
        }
        let file = sample_usage(&mut docker, 1_700_000_000_000).await.unwrap();
        assert_eq!(file.sampled_at_ms, 1_700_000_000_000);
        assert_eq!(file.instances.len(), 1);
        let instance = &file.instances[0];
        assert_eq!(instance.instance, "ofc-a");
        assert_eq!(instance.tenant_id, "t1");
        assert_eq!(instance.container_id, "c1");
        assert_eq!(instance.docker_id, "ofc-a");
        assert_eq!(instance.memory_max_bytes, Some(536870912));
        assert_eq!(instance.cpu_usage_ns, 9);
    }

    #[tokio::test]
    async fn zero_memory_limit_is_none() {
        let mut docker = MockDocker::default();
        {
            let mut state = docker.state();
            state
                .containers
                .insert("ofc-a".into(), container("standalone", true, 0));
            state.stats.insert("ofc-a".into(), raw("ofc-a", 1));
        }
        let file = sample_usage(&mut docker, 1).await.unwrap();
        assert_eq!(file.instances[0].memory_max_bytes, None);
    }

    #[tokio::test]
    async fn stats_error_skips_instance() {
        let mut docker = MockDocker::default();
        {
            let mut state = docker.state();
            for name in ["ofc-a", "ofc-b"] {
                state
                    .containers
                    .insert(name.into(), container("standalone", true, 0));
                state.stats.insert(name.into(), raw(name, 1));
            }
            state.fail_stats.push("ofc-a".into());
        }
        let file = sample_usage(&mut docker, 1).await.unwrap();
        assert_eq!(file.instances.len(), 1);
        assert_eq!(file.instances[0].instance, "ofc-b");
    }

    #[tokio::test]
    async fn list_failure_yields_none_and_leaves_file_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let old = UsageFile {
            sampled_at_ms: 7,
            instances: vec![],
        };
        write_usage(dir.path(), &old).unwrap();
        let before = std::fs::read(dir.path().join(USAGE_FILE)).unwrap();
        let mut docker = MockDocker::default();
        docker.state().fail_list = true;
        // run_loop writes only when sample_usage returns Some.
        assert!(sample_usage(&mut docker, 99).await.is_none());
        assert_eq!(std::fs::read(dir.path().join(USAGE_FILE)).unwrap(), before);
    }

    #[test]
    fn write_usage_is_atomic_0600() {
        let dir = tempfile::tempdir().unwrap();
        let file = UsageFile {
            sampled_at_ms: 1,
            instances: vec![],
        };
        write_usage(dir.path(), &file).unwrap();
        write_usage(dir.path(), &file).unwrap();
        let mode = std::fs::metadata(dir.path().join(USAGE_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(names, vec![USAGE_FILE.to_string()]);
    }

    #[test]
    fn usage_json_shape_is_stable() {
        let dir = tempfile::tempdir().unwrap();
        let file = UsageFile {
            sampled_at_ms: 1_700_000_000_000,
            instances: vec![
                InstanceUsage {
                    tenant_id: "t1".into(),
                    container_id: "c1".into(),
                    instance: "ofc-a".into(),
                    docker_id: "abc123".into(),
                    cpu_usage_ns: 123456789,
                    memory_bytes: 4096,
                    memory_max_bytes: Some(536870912),
                    net_rx_bytes: 110,
                    net_tx_bytes: 55,
                    blk_read_bytes: 15,
                    blk_write_bytes: 27,
                },
                InstanceUsage {
                    tenant_id: "t1".into(),
                    container_id: "c2".into(),
                    instance: "ofc-b".into(),
                    docker_id: "def456".into(),
                    cpu_usage_ns: 0,
                    memory_bytes: 0,
                    memory_max_bytes: None,
                    net_rx_bytes: 0,
                    net_tx_bytes: 0,
                    blk_read_bytes: 0,
                    blk_write_bytes: 0,
                },
            ],
        };
        write_usage(dir.path(), &file).unwrap();
        let text = std::fs::read_to_string(dir.path().join(USAGE_FILE)).unwrap();
        let expected = r#"{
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
      "blkWriteBytes": 27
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
        assert_eq!(text, expected);
        let back: UsageFile = serde_json::from_str(&text).unwrap();
        assert_eq!(back, file);
    }
}
