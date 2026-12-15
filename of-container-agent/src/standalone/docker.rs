//! The Docker operations the runner needs, behind a trait so reconcile can
//! be tested against an in-memory mock that records call order.

use std::collections::BTreeMap;
#[cfg(test)]
use std::collections::BTreeSet;
use std::io;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};

use super::naming;
use crate::docker_control::{percent_encode, DockerControl};

/// One runner-labelled container as Docker lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    /// Docker's container id: unique for every create, even when a later
    /// container reuses the same name.
    pub id: String,
    pub labels: BTreeMap<String, String>,
    pub running: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeInfo {
    pub labels: BTreeMap<String, String>,
    pub driver: String,
}

/// A container Docker reports as using a volume. `running` is Docker's own
/// state at list time; restore treats any running use as a writer conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeUse {
    pub name: String,
    pub running: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspected {
    pub running: bool,
    pub exit_code: i64,
    pub started_at: Option<String>,
    /// `HostConfig.Memory`; `None` when unlimited (0).
    pub memory_max_bytes: Option<u64>,
    /// Names of the Docker named volumes mounted into the container.
    pub volume_names: Vec<String>,
}

/// Disk usage of one local volume, from `GET /system/df`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeSize {
    pub labels: BTreeMap<String, String>,
    pub used_bytes: u64,
}

/// `/system/df` walks every volume on disk; give it longer than ordinary
/// calls but keep it under the usage reader's 90 s staleness window.
const VOLUME_SIZES_TIMEOUT: Duration = Duration::from_secs(45);

/// Raw cumulative counters from one Docker stats sample.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RawStats {
    pub cpu_usage_ns: u64,
    pub memory_bytes: u64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub blk_read_bytes: u64,
    pub blk_write_bytes: u64,
    pub docker_id: String,
}

/// Map a Docker Engine `GET /containers/{id}/stats` body to [`RawStats`].
/// Missing or null sections count as 0 (cgroup v2 reports `blkio` as null on
/// some hosts).
pub fn parse_stats(value: &Value) -> RawStats {
    let number = |pointer: &str| value.pointer(pointer).and_then(Value::as_u64).unwrap_or(0);
    let mut stats = RawStats {
        cpu_usage_ns: number("/cpu_stats/cpu_usage/total_usage"),
        memory_bytes: number("/memory_stats/usage"),
        docker_id: value
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        ..RawStats::default()
    };
    if let Some(networks) = value.get("networks").and_then(Value::as_object) {
        for network in networks.values() {
            stats.net_rx_bytes += network.get("rx_bytes").and_then(Value::as_u64).unwrap_or(0);
            stats.net_tx_bytes += network.get("tx_bytes").and_then(Value::as_u64).unwrap_or(0);
        }
    }
    if let Some(entries) = value
        .pointer("/blkio_stats/io_service_bytes_recursive")
        .and_then(Value::as_array)
    {
        for entry in entries {
            let bytes = entry.get("value").and_then(Value::as_u64).unwrap_or(0);
            match entry.get("op").and_then(Value::as_str) {
                Some("read" | "Read") => stats.blk_read_bytes += bytes,
                Some("write" | "Write") => stats.blk_write_bytes += bytes,
                _ => {}
            }
        }
    }
    stats
}

/// Bounded output of one non-interactive Docker exec.
///
/// Bytes beyond the per-stream cap are not retained; the truncated flag is
/// the honest signal that the stream did not fit the mediated-op result.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExecOutput {
    pub exit_code: i64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[async_trait]
pub trait DockerApi: Send {
    async fn ensure_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()>;
    /// Pull from the registry even when the reference is already present
    /// locally, so the pull itself proves `auth` (or anonymous access) can
    /// read the image. Succeeds only if the exact digest is then present.
    async fn pull_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()>;
    /// `Config.User` of the image (empty = root).
    async fn image_user(&mut self, reference: &str) -> io::Result<String>;
    async fn list_instances(&mut self) -> io::Result<Vec<Listed>>;
    async fn inspect(&mut self, name: &str) -> io::Result<Option<Inspected>>;
    async fn create(&mut self, name: &str, body: &Value) -> io::Result<()>;
    async fn start(&mut self, name: &str) -> io::Result<()>;
    async fn stop(&mut self, name: &str, grace: Duration) -> io::Result<()>;
    /// Force-remove; a missing container is success.
    async fn remove(&mut self, name: &str) -> io::Result<()>;
    /// Names of runner-owned bridges.
    async fn list_networks(&mut self) -> io::Result<Vec<String>>;
    async fn ensure_network(
        &mut self,
        name: &str,
        network_id: &str,
        subnet: &str,
        gateway: &str,
    ) -> io::Result<()>;
    async fn remove_network(&mut self, name: &str) -> io::Result<()>;
    async fn ensure_volume(
        &mut self,
        name: &str,
        labels: &BTreeMap<String, String>,
    ) -> io::Result<()>;
    /// Remove a volume; a missing volume is success.
    async fn remove_volume(&mut self, name: &str) -> io::Result<()>;
    /// Names of runner-owned volumes.
    async fn list_volumes(&mut self) -> io::Result<Vec<String>>;
    async fn put_archive(&mut self, name: &str, path: &str, tar: Vec<u8>) -> io::Result<()>;
    /// Streaming variant for large restore payload tars. Implementations must
    /// not require the archive to fit in memory.
    async fn put_archive_file(
        &mut self,
        name: &str,
        path: &str,
        tar: &std::path::Path,
    ) -> io::Result<()> {
        let _ = (name, path, tar);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "archive file put not supported",
        ))
    }
    /// Detailed volume shape; `Ok(None)` = no such volume.
    async fn volume_info(&mut self, name: &str) -> io::Result<Option<VolumeInfo>> {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "volume info not supported",
        ))
    }
    /// Containers Docker associates with `volume`, across ownership labels.
    /// Restore uses this as a writer-exclusion check, never as a cleanup list.
    async fn volume_containers(&mut self, volume: &str) -> io::Result<Vec<VolumeUse>> {
        let _ = volume;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "volume use list not supported",
        ))
    }
    /// One stats sample; a missing container is `Ok(None)`.
    async fn stats(&mut self, name: &str) -> io::Result<Option<RawStats>>;
    /// Bytes used per local volume, by volume name. Volumes Docker could not
    /// size are left out.
    async fn volume_sizes(&mut self) -> io::Result<BTreeMap<String, VolumeSize>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "volume sizes not supported",
        ))
    }
    /// Raw `GET /containers/{id}/logs` body (stdout+stderr, timestamps,
    /// multiplexed unless the container has a TTY): at most the last `tail`
    /// entries at or after `since_ns` (unix nanoseconds). `id` may be a name
    /// or a Docker id; using the id pins the read to one created container
    /// across a name reuse race. `Ok(None)` = no such container.
    async fn logs(
        &mut self,
        id: &str,
        since_ns: u64,
        tail: usize,
    ) -> io::Result<Option<Vec<u8>>> {
        let _ = (id, since_ns, tail);
        Ok(Some(Vec::new()))
    }
    /// Labels of a volume; `Ok(None)` = no such volume.
    async fn volume_labels(&mut self, name: &str) -> io::Result<Option<BTreeMap<String, String>>> {
        let _ = name;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "volume inspect not supported",
        ))
    }
    /// Stream `GET /containers/{name}/archive?path=` (a tar of `path`,
    /// available while the container is stopped) into `tx`.
    async fn archive_to(
        &mut self,
        name: &str,
        path: &str,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        let _ = (name, path, tx);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "archive get not supported",
        ))
    }
    /// Run one already-validated argv in a container and capture bounded
    /// stdout/stderr. `Ok(None)` means no such container. The argv is never
    /// shell-expanded; implementations must keep it exactly as passed.
    async fn exec_readonly(
        &mut self,
        name: &str,
        argv: &[String],
        timeout: Duration,
        stdout_cap: usize,
        stderr_cap: usize,
    ) -> io::Result<Option<ExecOutput>> {
        let _ = (name, argv, timeout, stdout_cap, stderr_cap);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exec not supported",
        ))
    }
}

#[derive(Clone)]
pub struct RealDocker {
    control: DockerControl,
    pull_timeout: Duration,
    timeout: Duration,
}

impl RealDocker {
    pub fn new(control: DockerControl, pull_timeout: Duration) -> Self {
        Self {
            control,
            pull_timeout,
            timeout: Duration::from_secs(30),
        }
    }

    async fn call(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> io::Result<(u16, Vec<u8>)> {
        let bytes = match body {
            Some(body) => serde_json::to_vec(body).map_err(io::Error::other)?,
            None => Vec::new(),
        };
        self.control
            .call(method, path, "application/json", &bytes, self.timeout)
            .await
    }

    fn label_filter() -> String {
        let filter =
            json!({ "label": [format!("{}={}", naming::LABEL_RUNNER, naming::RUNNER_VALUE)] });
        percent_encode(filter.to_string().as_bytes())
    }
}

/// Names of `Type: volume` entries in a Docker mounts array (`key` is `Name`
/// in inspect output, `Source` in a create body).
fn volume_mount_names(mounts: Option<&Value>, key: &str) -> Vec<String> {
    mounts
        .and_then(Value::as_array)
        .map(|mounts| {
            mounts
                .iter()
                .filter(|mount| mount.get("Type").and_then(Value::as_str) == Some("volume"))
                .filter_map(|mount| mount.get(key).and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// `Volumes` of a `/system/df` response. `UsageData.Size` is `-1` when Docker
/// could not size a volume; such volumes are left out.
pub(crate) fn parse_volume_sizes(value: &Value) -> BTreeMap<String, VolumeSize> {
    let Some(volumes) = value.get("Volumes").and_then(Value::as_array) else {
        return BTreeMap::new();
    };
    volumes
        .iter()
        .filter_map(|volume| {
            let name = volume.get("Name")?.as_str()?;
            let used_bytes = volume.pointer("/UsageData/Size")?.as_i64()?;
            let used_bytes = u64::try_from(used_bytes).ok()?;
            let labels = volume
                .get("Labels")
                .and_then(Value::as_object)
                .map(|labels| {
                    labels
                        .iter()
                        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            Some((name.to_string(), VolumeSize { labels, used_bytes }))
        })
        .collect()
}

fn status_error(operation: &str, status: u16) -> io::Error {
    io::Error::other(format!("Docker {operation} returned status {status}"))
}

/// Items of Docker's `GET /containers/json` response. A malformed row is
/// ignored rather than failing the whole list, matching the historical
/// behaviour for rows without a usable name.
fn parse_instance_list(value: &Value) -> io::Result<Vec<Listed>> {
    let items = value
        .as_array()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "list not an array"))?;
    let mut out = Vec::new();
    for item in items {
        let Some(name) = item
            .get("Names")
            .and_then(Value::as_array)
            .and_then(|names| names.first())
            .and_then(Value::as_str)
            .map(|name| name.trim_start_matches('/').to_string())
        else {
            continue;
        };
        let id = item
            .get("Id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let labels = item
            .get("Labels")
            .and_then(Value::as_object)
            .map(|labels| {
                labels
                    .iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        let running = item.get("State").and_then(Value::as_str) == Some("running");
        out.push(Listed {
            name,
            id,
            labels,
            running,
        });
    }
    Ok(out)
}

fn parse(body: &[u8], operation: &str) -> io::Result<Value> {
    serde_json::from_slice(body).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Docker {operation} response was not JSON"),
        )
    })
}

fn enc(value: &str) -> String {
    percent_encode(value.as_bytes())
}

fn append_capped(dst: &mut Vec<u8>, seen: &mut u64, cap: usize, chunk: &[u8]) -> bool {
    *seen += chunk.len() as u64;
    let room = cap.saturating_sub(dst.len());
    let take = chunk.len().min(room);
    if take > 0 {
        dst.extend_from_slice(&chunk[..take]);
    }
    take < chunk.len()
}

/// Docker's non-TTY exec stream framing: one 8-byte header per frame
/// (`stream type`, three zero bytes, big-endian payload length).
pub struct ParsedExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

pub fn parse_exec_frames(
    body: &[u8],
    stdout_cap: usize,
    stderr_cap: usize,
) -> io::Result<ParsedExecOutput> {
    let mut pos = 0usize;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut stdout_bytes = 0u64;
    let mut stderr_bytes = 0u64;
    let mut stdout_truncated = false;
    let mut stderr_truncated = false;
    while pos < body.len() {
        if body.len() - pos < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short Docker exec frame header",
            ));
        }
        let kind = body[pos];
        let len = u32::from_be_bytes([body[pos + 4], body[pos + 5], body[pos + 6], body[pos + 7]])
            as usize;
        pos += 8;
        if body.len() - pos < len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "short Docker exec frame payload",
            ));
        }
        let payload = &body[pos..pos + len];
        pos += len;
        match kind {
            1 => {
                stdout_truncated |=
                    append_capped(&mut stdout, &mut stdout_bytes, stdout_cap, payload)
            }
            2 => {
                stderr_truncated |=
                    append_capped(&mut stderr, &mut stderr_bytes, stderr_cap, payload)
            }
            _ => {}
        }
    }
    Ok(ParsedExecOutput {
        stdout,
        stderr,
        stdout_bytes,
        stderr_bytes,
        stdout_truncated,
        stderr_truncated,
    })
}

#[async_trait]
impl DockerApi for RealDocker {
    async fn ensure_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()> {
        self.control
            .ensure_image(reference, self.pull_timeout, auth)
            .await
    }

    async fn pull_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()> {
        self.control
            .pull_exact_image(reference, self.pull_timeout, auth)
            .await
    }

    async fn image_user(&mut self, reference: &str) -> io::Result<String> {
        let (status, body) = self
            .call("GET", &format!("/images/{}/json", enc(reference)), None)
            .await?;
        if status != 200 {
            return Err(status_error("image inspect", status));
        }
        let value = parse(&body, "image inspect")?;
        Ok(value
            .pointer("/Config/User")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    async fn list_instances(&mut self) -> io::Result<Vec<Listed>> {
        let path = format!("/containers/json?all=1&filters={}", Self::label_filter());
        let (status, body) = self.call("GET", &path, None).await?;
        if status != 200 {
            return Err(status_error("container list", status));
        }
        let value = parse(&body, "container list")?;
        parse_instance_list(&value)
    }

    async fn inspect(&mut self, name: &str) -> io::Result<Option<Inspected>> {
        let (status, body) = self
            .call("GET", &format!("/containers/{}/json", enc(name)), None)
            .await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(status_error("container inspect", status));
        }
        let value = parse(&body, "container inspect")?;
        let state = value.get("State").cloned().unwrap_or(Value::Null);
        Ok(Some(Inspected {
            running: state
                .get("Running")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            exit_code: state.get("ExitCode").and_then(Value::as_i64).unwrap_or(-1),
            started_at: state
                .get("StartedAt")
                .and_then(Value::as_str)
                .filter(|value| !value.starts_with("0001-"))
                .map(str::to_string),
            memory_max_bytes: value
                .pointer("/HostConfig/Memory")
                .and_then(Value::as_u64)
                .filter(|bytes| *bytes > 0),
            volume_names: volume_mount_names(value.get("Mounts"), "Name"),
        }))
    }

    async fn volume_sizes(&mut self) -> io::Result<BTreeMap<String, VolumeSize>> {
        let (status, body) = self
            .control
            .call(
                "GET",
                "/system/df?type=volume",
                "application/json",
                &[],
                VOLUME_SIZES_TIMEOUT,
            )
            .await?;
        if status != 200 {
            return Err(status_error("system df", status));
        }
        Ok(parse_volume_sizes(&parse(&body, "system df")?))
    }

    async fn create(&mut self, name: &str, body: &Value) -> io::Result<()> {
        let (status, _) = self
            .call(
                "POST",
                &format!("/containers/create?name={}", enc(name)),
                Some(body),
            )
            .await?;
        if status != 201 {
            return Err(status_error("container create", status));
        }
        Ok(())
    }

    async fn start(&mut self, name: &str) -> io::Result<()> {
        let (status, _) = self
            .call("POST", &format!("/containers/{}/start", enc(name)), None)
            .await?;
        if !matches!(status, 204 | 304) {
            return Err(status_error("container start", status));
        }
        Ok(())
    }

    async fn stop(&mut self, name: &str, grace: Duration) -> io::Result<()> {
        self.control.stop_container(name, grace.as_secs()).await
    }

    async fn logs(
        &mut self,
        id: &str,
        since_ns: u64,
        tail: usize,
    ) -> io::Result<Option<Vec<u8>>> {
        let path = format!(
            "/containers/{}/logs?stdout=1&stderr=1&timestamps=1&since={}.{:09}&tail={tail}",
            enc(id),
            since_ns / 1_000_000_000,
            since_ns % 1_000_000_000
        );
        let (status, body) = self.call("GET", &path, None).await?;
        match status {
            200 => Ok(Some(body)),
            404 => Ok(None),
            _ => Err(status_error("container logs", status)),
        }
    }

    async fn remove(&mut self, name: &str) -> io::Result<()> {
        let (status, _) = self
            .call(
                "DELETE",
                &format!("/containers/{}?force=1", enc(name)),
                None,
            )
            .await?;
        if !matches!(status, 204 | 404) {
            return Err(status_error("container remove", status));
        }
        Ok(())
    }

    async fn list_networks(&mut self) -> io::Result<Vec<String>> {
        let path = format!("/networks?filters={}", Self::label_filter());
        let (status, body) = self.call("GET", &path, None).await?;
        if status != 200 {
            return Err(status_error("network list", status));
        }
        let value = parse(&body, "network list")?;
        Ok(value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("Name").and_then(Value::as_str))
                    .filter(|name| name.starts_with("ofn-"))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn ensure_network(
        &mut self,
        name: &str,
        network_id: &str,
        subnet: &str,
        gateway: &str,
    ) -> io::Result<()> {
        let (status, body) = self
            .call("GET", &format!("/networks/{}", enc(name)), None)
            .await?;
        if status == 200 {
            // Never adopt a same-named network that is not ours or whose
            // addressing differs: firewall/anti-spoof rules assume both.
            let value = parse(&body, "network inspect")?;
            let owned = value
                .pointer(&format!(
                    "/Labels/{}",
                    naming::LABEL_RUNNER.replace('/', "~1")
                ))
                .and_then(Value::as_str)
                == Some(naming::RUNNER_VALUE);
            let same_subnet = value
                .pointer("/IPAM/Config/0/Subnet")
                .and_then(Value::as_str)
                == Some(subnet);
            let ipv6 = value
                .get("EnableIPv6")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if owned && same_subnet && !ipv6 {
                return Ok(());
            }
            return Err(io::Error::other(format!(
                "network {name} exists with a foreign or stale shape"
            )));
        }
        if status != 404 {
            return Err(status_error("network inspect", status));
        }
        let body = json!({
            "Name": name,
            "Driver": "bridge",
            "CheckDuplicate": true,
            "Internal": false,
            "Attachable": false,
            "EnableIPv6": false,
            "IPAM": { "Driver": "default", "Config": [{ "Subnet": subnet, "Gateway": gateway }] },
            "Options": {
                "com.docker.network.bridge.name": name,
                "com.docker.network.bridge.enable_icc": "true",
                "com.docker.network.bridge.enable_ip_masquerade": "true",
                "com.docker.network.enable_ipv6": "false",
            },
            "Labels": {
                naming::LABEL_RUNNER: naming::RUNNER_VALUE,
                naming::LABEL_ENV: network_id,
            },
        });
        let (status, _) = self.call("POST", "/networks/create", Some(&body)).await?;
        if status != 201 {
            return Err(status_error("network create", status));
        }
        Ok(())
    }

    async fn remove_network(&mut self, name: &str) -> io::Result<()> {
        let (status, _) = self
            .call("DELETE", &format!("/networks/{}", enc(name)), None)
            .await?;
        if !matches!(status, 204 | 404) {
            return Err(status_error("network remove", status));
        }
        Ok(())
    }

    async fn ensure_volume(
        &mut self,
        name: &str,
        labels: &BTreeMap<String, String>,
    ) -> io::Result<()> {
        let (status, body) = self
            .call("GET", &format!("/volumes/{}", enc(name)), None)
            .await?;
        if status == 200 {
            let value = parse(&body, "volume inspect")?;
            let owned = value
                .get("Labels")
                .and_then(|labels| labels.get(naming::LABEL_RUNNER))
                .and_then(Value::as_str)
                == Some(naming::RUNNER_VALUE);
            if !owned {
                return Err(io::Error::other(format!(
                    "volume {name} is not runner-owned"
                )));
            }
            return Ok(());
        }
        if status != 404 {
            return Err(status_error("volume inspect", status));
        }
        let body = json!({ "Name": name, "Driver": "local", "Labels": labels });
        let (status, _) = self.call("POST", "/volumes/create", Some(&body)).await?;
        if status != 201 {
            return Err(status_error("volume create", status));
        }
        Ok(())
    }

    async fn remove_volume(&mut self, name: &str) -> io::Result<()> {
        let (status, _) = self
            .call("DELETE", &format!("/volumes/{}", enc(name)), None)
            .await?;
        if !matches!(status, 204 | 404) {
            return Err(status_error("volume remove", status));
        }
        Ok(())
    }

    async fn list_volumes(&mut self) -> io::Result<Vec<String>> {
        let path = format!("/volumes?filters={}", Self::label_filter());
        let (status, body) = self.call("GET", &path, None).await?;
        if status != 200 {
            return Err(status_error("volume list", status));
        }
        let value = parse(&body, "volume list")?;
        Ok(value
            .get("Volumes")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.get("Name").and_then(Value::as_str))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn put_archive(&mut self, name: &str, path: &str, tar: Vec<u8>) -> io::Result<()> {
        let (status, _) = self
            .control
            .call(
                "PUT",
                &format!("/containers/{}/archive?path={}", enc(name), enc(path)),
                "application/x-tar",
                &tar,
                self.timeout,
            )
            .await?;
        if status != 200 {
            return Err(status_error("archive put", status));
        }
        Ok(())
    }

    async fn volume_labels(&mut self, name: &str) -> io::Result<Option<BTreeMap<String, String>>> {
        Ok(self.volume_info(name).await?.map(|info| info.labels))
    }

    async fn volume_info(&mut self, name: &str) -> io::Result<Option<VolumeInfo>> {
        let (status, body) = self
            .call("GET", &format!("/volumes/{}", enc(name)), None)
            .await?;
        match status {
            200 => {}
            404 => return Ok(None),
            _ => return Err(status_error("volume inspect", status)),
        }
        let value = parse(&body, "volume inspect")?;
        if value.get("Name").and_then(Value::as_str) != Some(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker volume inspect name mismatch",
            ));
        }
        Ok(Some(VolumeInfo {
            labels: value
                .get("Labels")
                .and_then(Value::as_object)
                .map(|labels| {
                    labels
                        .iter()
                        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                        .collect()
                })
                .unwrap_or_default(),
            driver: value
                .get("Driver")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        }))
    }

    async fn volume_containers(&mut self, volume: &str) -> io::Result<Vec<VolumeUse>> {
        let filter = json!({ "volume": [volume] });
        let path = format!(
            "/containers/json?all=1&filters={}",
            percent_encode(filter.to_string().as_bytes())
        );
        let (status, body) = self.call("GET", &path, None).await?;
        if status != 200 {
            return Err(status_error("volume container list", status));
        }
        let value = parse(&body, "volume container list")?;
        let items = value.as_array().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker volume container list was not an array",
            )
        })?;
        let mut out = Vec::new();
        for item in items {
            // Newer Docker versions include Mounts in the list response. When
            // present, re-check the exact volume name client-side; when absent,
            // keep the filtered row as conservative evidence rather than
            // accidentally dropping a writer.
            if let Some(mounts) = item.get("Mounts").and_then(Value::as_array) {
                let exact = mounts.iter().any(|mount| {
                    mount.get("Type").and_then(Value::as_str) == Some("volume")
                        && mount.get("Name").and_then(Value::as_str) == Some(volume)
                });
                if !exact {
                    continue;
                }
            }
            let name = item
                .get("Names")
                .and_then(Value::as_array)
                .and_then(|names| names.first())
                .and_then(Value::as_str)
                .map(|name| name.trim_start_matches('/').to_string())
                .unwrap_or_else(|| {
                    item.get("Id")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .chars()
                        .take(12)
                        .collect()
                });
            out.push(VolumeUse {
                name,
                // Only states that cannot be writing count as idle; running,
                // restarting, paused, removing or an unknown state may still
                // write (or resume writing) and must block an apply.
                running: !matches!(
                    item.get("State").and_then(Value::as_str),
                    Some("created" | "exited" | "dead")
                ),
            });
        }
        Ok(out)
    }

    async fn put_archive_file(
        &mut self,
        name: &str,
        path: &str,
        tar: &std::path::Path,
    ) -> io::Result<()> {
        let status = self
            .control
            .stream_put_file(
                &format!("/containers/{}/archive?path={}", enc(name), enc(path)),
                tar,
                "application/x-tar",
                // A validated restore tar is plaintext-bounded, not small:
                // 256 GiB over the local Docker socket can legitimately take
                // far longer than the backup inspection timeout. Keep the
                // same six-hour outer bound as restore apply.
                Duration::from_secs(6 * 3600),
            )
            .await?;
        if status != 200 {
            return Err(status_error("archive put", status));
        }
        Ok(())
    }

    async fn archive_to(
        &mut self,
        name: &str,
        path: &str,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        let status = self
            .control
            .stream_get(
                &format!("/containers/{}/archive?path={}", enc(name), enc(path)),
                Duration::from_secs(300),
                tx,
            )
            .await?;
        if status != 200 {
            return Err(status_error("archive get", status));
        }
        Ok(())
    }

    async fn exec_readonly(
        &mut self,
        name: &str,
        argv: &[String],
        timeout: Duration,
        stdout_cap: usize,
        stderr_cap: usize,
    ) -> io::Result<Option<ExecOutput>> {
        if argv.is_empty()
            || argv.len() > 32
            || argv
                .iter()
                .any(|part| part.is_empty() || part.len() > 1024 || part.contains('\0'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid exec argv",
            ));
        }
        let create = json!({
            "AttachStdout": true,
            "AttachStderr": true,
            "Tty": false,
            "Cmd": argv,
        });
        let (status, body) = self
            .call(
                "POST",
                &format!("/containers/{}/exec", enc(name)),
                Some(&create),
            )
            .await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 201 {
            return Err(status_error("exec create", status));
        }
        let created = parse(&body, "exec create")?;
        let exec_id = created
            .get("Id")
            .and_then(Value::as_str)
            .filter(|id| id.len() <= 128 && id.bytes().all(|b| b.is_ascii_alphanumeric()))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "Docker exec id invalid"))?;
        let start = json!({ "Detach": false, "Tty": false });
        let bytes = serde_json::to_vec(&start).map_err(io::Error::other)?;
        let (status, body) = self
            .control
            .call(
                "POST",
                &format!("/exec/{}/start", enc(exec_id)),
                "application/json",
                &bytes,
                timeout,
            )
            .await?;
        if status != 200 {
            return Err(status_error("exec start", status));
        }
        let parsed = parse_exec_frames(&body, stdout_cap, stderr_cap)?;
        let (inspect_status, inspect_body) = self
            .call("GET", &format!("/exec/{}/json", enc(exec_id)), None)
            .await?;
        if inspect_status != 200 {
            return Err(status_error("exec inspect", inspect_status));
        }
        let inspected = parse(&inspect_body, "exec inspect")?;
        if inspected.get("Running").and_then(Value::as_bool) == Some(true) {
            return Err(io::Error::other(
                "Docker exec still running after start completed",
            ));
        }
        let exit_code = inspected
            .get("ExitCode")
            .and_then(Value::as_i64)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "Docker exec exit code missing")
            })?;
        Ok(Some(ExecOutput {
            exit_code,
            stdout: parsed.stdout,
            stderr: parsed.stderr,
            stdout_bytes: parsed.stdout_bytes,
            stderr_bytes: parsed.stderr_bytes,
            stdout_truncated: parsed.stdout_truncated,
            stderr_truncated: parsed.stderr_truncated,
        }))
    }

    async fn stats(&mut self, name: &str) -> io::Result<Option<RawStats>> {
        let (status, body) = self
            .call(
                "GET",
                &format!("/containers/{}/stats?stream=false&one-shot=true", enc(name)),
                None,
            )
            .await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(status_error("container stats", status));
        }
        Ok(Some(parse_stats(&parse(&body, "container stats")?)))
    }
}

#[cfg(test)]
pub mod mock {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Debug)]
    pub struct MockContainer {
        pub body: Value,
        /// Docker-like container id. Creates mint a fresh value even when a
        /// name is reused, so log tests exercise the production identity rule.
        pub id: String,
        pub running: bool,
        pub exit_code: i64,
        pub archives: Vec<(String, Vec<u8>)>,
    }

    /// Called on every stop with the stopping container still running, so a
    /// test can observe external state (such as proxy backends) mid-retire.
    #[derive(Default)]
    pub struct StopProbe(pub Option<Box<dyn Fn() -> usize + Send>>);

    impl std::fmt::Debug for StopProbe {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(if self.0.is_some() {
                "StopProbe(set)"
            } else {
                "StopProbe(none)"
            })
        }
    }

    #[derive(Default, Debug)]
    pub struct MockState {
        pub calls: Vec<String>,
        /// `(container, grace)` for every stop call, including containers
        /// that no longer exist.
        pub stops: Vec<(String, Duration)>,
        pub stop_probe: StopProbe,
        /// `(container, probe result)` for every stop while `stop_probe` is set.
        pub backends_at_stop: Vec<(String, usize)>,
        pub containers: BTreeMap<String, MockContainer>,
        /// Number of containers ever created, used to mint Docker-like ids.
        pub next_container_id: u64,
        /// Every create body ever accepted, keyed by container name; retained
        /// after removal so tests can inspect short-lived helpers.
        pub create_bodies: BTreeMap<String, Value>,
        pub networks: BTreeMap<String, String>,
        pub network_ensures: usize,
        pub volumes: BTreeMap<String, BTreeMap<String, String>>,
        pub image_user: String,
        /// Locally present images, by Docker-normalized `identity@digest`.
        pub images: BTreeSet<String>,
        /// Normalized `identity@digest` images whose registry refuses
        /// anonymous pulls (private images).
        pub private_images: BTreeSet<String>,
        pub fail_create: bool,
        /// Docker start returns an I/O error before changing state.
        pub fail_start: bool,
        /// Artificial registry latency for image preparation tests.
        pub pull_delay: Duration,
        pub active_pulls: usize,
        pub max_active_pulls: usize,
        /// Docker stop/remove calls return an I/O error before changing state.
        pub fail_stop: bool,
        pub fail_remove: bool,
        /// Docker start applies the state change but reports an ambiguous I/O error.
        pub start_errors_after_start: bool,
        pub stats: BTreeMap<String, RawStats>,
        pub fail_stats: Vec<String>,
        pub fail_list: bool,
        /// Bytes used per volume name, served by `volume_sizes` with the
        /// volume's labels from `volumes`.
        pub volume_sizes: BTreeMap<String, u64>,
        pub fail_volume_sizes: bool,
        /// Raw logs body per container (returned whatever `since` is, as
        /// Docker's inclusive `since` may repeat entries).
        pub logs: BTreeMap<String, Vec<u8>>,
        /// Lookup key of every logs call, so tests can tell a name read from
        /// an id-pinned read.
        pub log_requests: Vec<String>,
        /// Exec invocations `(container, argv)`, for assertions.
        pub execs: Vec<(String, Vec<String>)>,
        /// Response for every exec; absent means success with empty output.
        pub exec_result: Option<ExecOutput>,
        /// Exact argv → response, checked before the generic `exec_result`.
        /// Mediated exec tests use this to script canonicalization followed
        /// by the final read/list command.
        pub exec_results: BTreeMap<Vec<String>, ExecOutput>,
        /// Error message for every exec.
        pub exec_error: Option<String>,
        /// `(argv substring, exit code)` failures for otherwise emulated
        /// volume-copy commands. The copy is applied partially before the
        /// nonzero exit, as a real interrupted copy can be.
        pub exec_exit_failures: Vec<(String, i64)>,
        /// Tar body served by `archive_to`, per (container, path).
        pub archive_out: BTreeMap<(String, String), Vec<u8>>,
        /// Persistent volume tar body used when a mounted container has no
        /// explicit `archive_out` fixture.
        pub volume_data: BTreeMap<String, Vec<u8>>,
        /// `(uid, gid, mode)` per volume name, served to the emulated
        /// `stat`/`chown`/`chmod` root-metadata commands. Absent volumes read
        /// as a fresh Docker root (`0:0`, mode `0755`).
        pub volume_roots: BTreeMap<String, (u64, u64, u32)>,
        /// `(archive source, business instances sharing its container id)`
        /// counted synchronously when the archive starts.
        pub archive_business_instances: Vec<(String, usize)>,
        /// `archive_to` fails after sending its first chunk.
        pub fail_archive: bool,
        /// `archive_to` never finishes (deadline tests).
        pub archive_hang: bool,
    }

    /// Shared so the test can inspect and mutate state while the runner owns
    /// the `MockDocker`.
    #[derive(Clone, Default)]
    pub struct MockDocker(pub Arc<Mutex<MockState>>);

    impl MockDocker {
        pub fn state(&self) -> std::sync::MutexGuard<'_, MockState> {
            self.0.lock().unwrap()
        }
        fn log(&self, call: String) {
            self.state().calls.push(call);
        }
        pub fn take_calls(&self) -> Vec<String> {
            std::mem::take(&mut self.state().calls)
        }
        /// Simulate a process exit.
        pub fn exit(&self, name: &str, code: i64) {
            let mut state = self.state();
            let container = state.containers.get_mut(name).expect("container");
            container.running = false;
            container.exit_code = code;
        }
    }

    fn mock_image_key(reference: &str) -> String {
        of_config::normalized_image_identity(reference)
            .map(|(identity, digest)| format!("{identity}@{digest}"))
            .unwrap_or_else(|| reference.to_string())
    }

    impl MockDocker {
        fn registry_pull(&self, key: &str, auth: Option<&str>) -> io::Result<()> {
            let mut state = self.state();
            if auth.is_none() && state.private_images.contains(key) {
                return Err(io::Error::other("registry denied anonymous pull"));
            }
            state.images.insert(key.to_string());
            Ok(())
        }
    }

    fn mount_source(body: &Value, target: &str) -> Option<String> {
        body["HostConfig"]["Mounts"]
            .as_array()?
            .iter()
            .find(|mount| {
                mount["Type"].as_str() == Some("volume") && mount["Target"].as_str() == Some(target)
            })?
            .get("Source")?
            .as_str()
            .map(str::to_string)
    }

    fn empty_exec(exit_code: i64, stdout: Vec<u8>, stderr: Vec<u8>) -> ExecOutput {
        ExecOutput {
            exit_code,
            stdout_bytes: stdout.len() as u64,
            stderr_bytes: stderr.len() as u64,
            stdout,
            stderr,
            stdout_truncated: false,
            stderr_truncated: false,
        }
    }

    /// Emulate just the fixed volume-copy shell commands the restore helper
    /// issues. Volume bytes remain opaque tar bytes in `volume_data`; what is
    /// tested here is copy direction, clearing, partial failure and rollback.
    fn emulate_volume_command(
        state: &mut MockState,
        name: &str,
        argv: &[String],
    ) -> Option<ExecOutput> {
        let body = state.containers.get(name)?.body.clone();
        let volume_at = |path: &str| mount_source(&body, path);
        let text = argv.join(" ");
        let injected = state
            .exec_exit_failures
            .iter()
            .find(|(needle, _)| text.contains(needle))
            .cloned();
        let command = if argv.len() > 2 && argv[0] == "timeout" {
            &argv[2..]
        } else {
            argv
        };

        if command
            == [
                "find",
                "/dst",
                "-mindepth",
                "1",
                "-maxdepth",
                "1",
                "-exec",
                "rm",
                "-rf",
                "{}",
                "+",
            ]
        {
            if let Some(dst) = volume_at("/dst") {
                state.volume_data.insert(dst, Vec::new());
            }
            return injected
                .map(|(_, code)| empty_exec(code, Vec::new(), b"clear failed".to_vec()))
                .or_else(|| Some(empty_exec(0, Vec::new(), Vec::new())));
        }
        if command == ["stat", "-c", "%u %g %a", "/dst"] {
            let root = volume_at("/dst")
                .and_then(|volume| state.volume_roots.get(&volume).copied())
                .unwrap_or((0, 0, 0o755));
            if let Some((_, code)) = injected {
                return Some(empty_exec(code, Vec::new(), b"stat failed".to_vec()));
            }
            let stdout = format!("{} {} {:o}\n", root.0, root.1, root.2).into_bytes();
            return Some(empty_exec(0, stdout, Vec::new()));
        }
        if command.len() == 3 && (command[0] == "chown" || command[0] == "chmod") {
            if let Some((_, code)) = injected {
                return Some(empty_exec(code, Vec::new(), b"metadata failed".to_vec()));
            }
            if let Some(volume) = volume_at(&command[2]) {
                let root = state.volume_roots.entry(volume).or_insert((0, 0, 0o755));
                if command[0] == "chown" {
                    if let Some((uid, gid)) = command[1].split_once(':') {
                        if let (Ok(uid), Ok(gid)) = (uid.parse::<u64>(), gid.parse::<u64>()) {
                            root.0 = uid;
                            root.1 = gid;
                        }
                    }
                } else if let Ok(mode) = u32::from_str_radix(&command[1], 8) {
                    root.2 = mode;
                }
            }
            return Some(empty_exec(0, Vec::new(), Vec::new()));
        }
        if command == ["sh", "-c", "ls -A /dst 2>/dev/null | head -n 1"] {
            let empty = volume_at("/dst")
                .and_then(|dst| state.volume_data.get(&dst).cloned())
                .is_none_or(|data| data.is_empty());
            let stdout = if empty { Vec::new() } else { b"x\n".to_vec() };
            return Some(empty_exec(0, stdout, Vec::new()));
        }
        let copy = if command.len() == 4 && command[0] == "cp" && command[1] == "-a" {
            let from = command[2].strip_suffix("/.")?;
            let to = command[3].strip_suffix('/')?;
            Some((from.to_string(), to.to_string()))
        } else {
            None
        };
        if let Some((from, to)) = copy {
            let from_volume = volume_at(&from)?;
            let to_volume = volume_at(&to)?;
            if let Some((_, code)) = injected {
                let source = state
                    .volume_data
                    .get(&from_volume)
                    .cloned()
                    .unwrap_or_default();
                let partial_len = source.len() / 2;
                state
                    .volume_data
                    .insert(to_volume, source[..partial_len].to_vec());
                return Some(empty_exec(code, Vec::new(), b"copy failed".to_vec()));
            }
            let data = state
                .volume_data
                .get(&from_volume)
                .cloned()
                .unwrap_or_default();
            state.volume_data.insert(to_volume, data);
            return Some(empty_exec(0, Vec::new(), Vec::new()));
        }
        None
    }

    #[async_trait]
    impl DockerApi for MockDocker {
        async fn ensure_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()> {
            self.log(format!("pull {reference} auth={}", auth.is_some()));
            {
                let mut state = self.state();
                state.active_pulls += 1;
                state.max_active_pulls = state.max_active_pulls.max(state.active_pulls);
            }
            let delay = self.state().pull_delay;
            if delay > Duration::ZERO {
                tokio::time::sleep(delay).await;
            }
            let key = mock_image_key(reference);
            let result = if self.state().images.contains(&key) {
                Ok(())
            } else {
                self.registry_pull(&key, auth)
            };
            self.state().active_pulls -= 1;
            result
        }
        async fn pull_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()> {
            self.log(format!("force-pull {reference} auth={}", auth.is_some()));
            {
                let mut state = self.state();
                state.active_pulls += 1;
                state.max_active_pulls = state.max_active_pulls.max(state.active_pulls);
            }
            let delay = self.state().pull_delay;
            if delay > Duration::ZERO {
                tokio::time::sleep(delay).await;
            }
            let key = mock_image_key(reference);
            let result = self.registry_pull(&key, auth);
            self.state().active_pulls -= 1;
            result
        }
        async fn image_user(&mut self, _reference: &str) -> io::Result<String> {
            Ok(self.state().image_user.clone())
        }
        async fn list_instances(&mut self) -> io::Result<Vec<Listed>> {
            if self.state().fail_list {
                return Err(io::Error::other("mock list failure"));
            }
            Ok(self
                .state()
                .containers
                .iter()
                .map(|(name, container)| Listed {
                    name: name.clone(),
                    id: container.id.clone(),
                    labels: container.body["Labels"]
                        .as_object()
                        .map(|labels| {
                            labels
                                .iter()
                                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                                .collect()
                        })
                        .unwrap_or_default(),
                    running: container.running,
                })
                .collect())
        }
        async fn inspect(&mut self, name: &str) -> io::Result<Option<Inspected>> {
            Ok(self.state().containers.get(name).map(|c| Inspected {
                running: c.running,
                exit_code: c.exit_code,
                started_at: None,
                memory_max_bytes: c.body["HostConfig"]["Memory"]
                    .as_u64()
                    .filter(|bytes| *bytes > 0),
                volume_names: super::volume_mount_names(
                    c.body.pointer("/HostConfig/Mounts"),
                    "Source",
                ),
            }))
        }
        async fn volume_sizes(&mut self) -> io::Result<BTreeMap<String, VolumeSize>> {
            let state = self.state();
            if state.fail_volume_sizes {
                return Err(io::Error::other("system df failed"));
            }
            Ok(state
                .volume_sizes
                .iter()
                .map(|(name, used_bytes)| {
                    let labels = state.volumes.get(name).cloned().unwrap_or_default();
                    (
                        name.clone(),
                        VolumeSize {
                            labels,
                            used_bytes: *used_bytes,
                        },
                    )
                })
                .collect())
        }
        async fn create(&mut self, name: &str, body: &Value) -> io::Result<()> {
            self.log(format!("create {name}"));
            let mut state = self.state();
            if state.fail_create {
                return Err(io::Error::other("create failed"));
            }
            state.create_bodies.insert(name.to_string(), body.clone());
            state.next_container_id = state.next_container_id.saturating_add(1);
            let id = format!("{:064x}", state.next_container_id);
            state.containers.insert(
                name.to_string(),
                MockContainer {
                    body: body.clone(),
                    id,
                    running: false,
                    exit_code: 0,
                    archives: vec![],
                },
            );
            Ok(())
        }
        async fn start(&mut self, name: &str) -> io::Result<()> {
            self.log(format!("start {name}"));
            let mut state = self.state();
            if state.fail_start {
                return Err(io::Error::other("start failed"));
            }
            let error_after_start = state.start_errors_after_start;
            let container = state
                .containers
                .get_mut(name)
                .ok_or_else(|| io::Error::other("no such container"))?;
            container.running = true;
            if error_after_start {
                return Err(io::Error::other("start failed"));
            }
            Ok(())
        }
        async fn stop(&mut self, name: &str, grace: Duration) -> io::Result<()> {
            self.log(format!("stop {name}"));
            let mut state = self.state();
            state.stops.push((name.to_string(), grace));
            if let Some(count) = state.stop_probe.0.as_ref().map(|probe| probe()) {
                state.backends_at_stop.push((name.to_string(), count));
            }
            if state.fail_stop {
                return Err(io::Error::other("stop failed"));
            }
            drop(state);
            if let Some(container) = self.state().containers.get_mut(name) {
                container.running = false;
            }
            Ok(())
        }
        async fn remove(&mut self, name: &str) -> io::Result<()> {
            self.log(format!("remove {name}"));
            let mut state = self.state();
            if state.fail_remove {
                return Err(io::Error::other("remove failed"));
            }
            state.containers.remove(name);
            Ok(())
        }
        async fn list_networks(&mut self) -> io::Result<Vec<String>> {
            Ok(self.state().networks.keys().cloned().collect())
        }
        async fn ensure_network(
            &mut self,
            name: &str,
            _network_id: &str,
            subnet: &str,
            _gateway: &str,
        ) -> io::Result<()> {
            let mut state = self.state();
            state.network_ensures += 1;
            if !state.networks.contains_key(name) {
                state.calls.push(format!("network-create {name} {subnet}"));
                state.networks.insert(name.to_string(), subnet.to_string());
            }
            Ok(())
        }
        async fn remove_network(&mut self, name: &str) -> io::Result<()> {
            self.log(format!("network-remove {name}"));
            self.state().networks.remove(name);
            Ok(())
        }
        async fn ensure_volume(
            &mut self,
            name: &str,
            labels: &BTreeMap<String, String>,
        ) -> io::Result<()> {
            let mut state = self.state();
            if !state.volumes.contains_key(name) {
                state.calls.push(format!("volume-create {name}"));
                state.volumes.insert(name.to_string(), labels.clone());
            }
            Ok(())
        }
        async fn remove_volume(&mut self, name: &str) -> io::Result<()> {
            self.log(format!("volume-remove {name}"));
            self.state().volumes.remove(name);
            Ok(())
        }
        async fn list_volumes(&mut self) -> io::Result<Vec<String>> {
            Ok(self.state().volumes.keys().cloned().collect())
        }
        async fn put_archive(&mut self, name: &str, path: &str, tar: Vec<u8>) -> io::Result<()> {
            self.log(format!("archive {name} {path}"));
            let mut state = self.state();
            let container = state
                .containers
                .get_mut(name)
                .ok_or_else(|| io::Error::other("no such container"))?;
            container.archives.push((path.to_string(), tar));
            Ok(())
        }
        async fn stats(&mut self, name: &str) -> io::Result<Option<RawStats>> {
            let state = self.state();
            if state.fail_stats.iter().any(|failing| failing == name) {
                return Err(io::Error::other("stats failed"));
            }
            Ok(state.stats.get(name).cloned())
        }
        async fn volume_labels(
            &mut self,
            name: &str,
        ) -> io::Result<Option<BTreeMap<String, String>>> {
            Ok(self.state().volumes.get(name).cloned())
        }
        async fn volume_info(&mut self, name: &str) -> io::Result<Option<VolumeInfo>> {
            Ok(self.state().volumes.get(name).map(|labels| VolumeInfo {
                labels: labels.clone(),
                driver: "local".into(),
            }))
        }

        async fn volume_containers(&mut self, volume: &str) -> io::Result<Vec<VolumeUse>> {
            Ok(self
                .state()
                .containers
                .iter()
                .filter(|(_, container)| {
                    container.body["HostConfig"]["Mounts"]
                        .as_array()
                        .is_some_and(|mounts| {
                            mounts.iter().any(|mount| {
                                mount["Type"].as_str() == Some("volume")
                                    && mount["Source"].as_str() == Some(volume)
                            })
                        })
                })
                .map(|(name, container)| VolumeUse {
                    name: name.clone(),
                    running: container.running,
                })
                .collect())
        }

        async fn put_archive_file(
            &mut self,
            name: &str,
            path: &str,
            tar: &std::path::Path,
        ) -> io::Result<()> {
            self.log(format!("archive-file {name} {path}"));
            let bytes = std::fs::read(tar)?;
            let mut state = self.state();
            let container = state
                .containers
                .get_mut(name)
                .ok_or_else(|| io::Error::other("no such container"))?;
            container.archives.push((path.to_string(), bytes.clone()));
            if let Some(source) = mount_source(&container.body, path) {
                state.volume_data.insert(source, bytes);
            }
            Ok(())
        }

        async fn archive_to(
            &mut self,
            name: &str,
            path: &str,
            tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        ) -> io::Result<()> {
            self.log(format!("archive-get {name} {path}"));
            let (body, fail, hang) = {
                let mut state = self.state();
                if !state.containers.contains_key(name) {
                    return Err(status_error("archive get", 404));
                }
                let container = &state.containers[name];
                let container_id = container.body["Labels"][naming::LABEL_CONTAINER].as_str();
                let business_instances = state
                    .containers
                    .values()
                    .filter(|candidate| {
                        candidate.body["Labels"][naming::LABEL_CONTAINER].as_str() == container_id
                            && candidate.body["Labels"][naming::LABEL_DEPLOYMENT]
                                .as_str()
                                .is_some()
                    })
                    .count();
                state
                    .archive_business_instances
                    .push((name.to_string(), business_instances));
                let explicit = state
                    .archive_out
                    .get(&(name.to_string(), path.to_string()))
                    .cloned();
                let volume = explicit.or_else(|| {
                    let container = &state.containers[name];
                    container.body["HostConfig"]["Mounts"]
                        .as_array()
                        .and_then(|mounts| {
                            mounts.iter().find(|mount| {
                                mount["Target"].as_str() == Some(path)
                                    && mount["Type"].as_str() == Some("volume")
                            })
                        })
                        .and_then(|mount| mount["Source"].as_str())
                        .and_then(|source| state.volume_data.get(source).cloned())
                });
                (
                    volume.unwrap_or_default(),
                    state.fail_archive,
                    state.archive_hang,
                )
            };
            if hang {
                std::future::pending::<()>().await;
            }
            for chunk in body.chunks(7000) {
                tx.send(chunk.to_vec())
                    .await
                    .map_err(|_| io::Error::other("closed"))?;
                if fail {
                    return Err(io::Error::other("mock archive failure"));
                }
            }
            Ok(())
        }
        async fn exec_readonly(
            &mut self,
            name: &str,
            argv: &[String],
            _timeout: Duration,
            _stdout_cap: usize,
            _stderr_cap: usize,
        ) -> io::Result<Option<ExecOutput>> {
            self.log(format!("exec {name} {}", argv.join(" ")));
            let mut state = self.state();
            if !state.containers.contains_key(name) {
                return Ok(None);
            }
            state.execs.push((name.to_string(), argv.to_vec()));
            if let Some(error) = state.exec_error.clone() {
                return Err(io::Error::other(error));
            }
            if let Some(output) = emulate_volume_command(&mut state, name, argv) {
                return Ok(Some(output));
            }
            if let Some(output) = state.exec_results.get(argv).cloned() {
                return Ok(Some(output));
            }
            Ok(Some(state.exec_result.clone().unwrap_or(ExecOutput {
                exit_code: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_bytes: 0,
                stderr_bytes: 0,
                stdout_truncated: false,
                stderr_truncated: false,
            })))
        }

        async fn logs(
            &mut self,
            id: &str,
            _since_ns: u64,
            _tail: usize,
        ) -> io::Result<Option<Vec<u8>>> {
            let mut state = self.state();
            state.log_requests.push(id.to_string());
            let key = if state.containers.contains_key(id) {
                id.to_string()
            } else {
                let Some((key, _)) = state
                    .containers
                    .iter()
                    .find(|(_, container)| container.id == id)
                else {
                    return Ok(None);
                };
                key.clone()
            };
            Ok(Some(state.logs.get(&key).cloned().unwrap_or_default()))
        }
    }
}

#[cfg(test)]
mod exec_frame_tests {
    use super::{parse_exec_frames, parse_instance_list};

    fn frame(kind: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![kind, 0, 0, 0];
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn instance_list_carries_docker_ids() {
        let parsed = parse_instance_list(&serde_json::json!([
            {
                "Id": "a".repeat(64),
                "Names": ["/ofc-a"],
                "State": "running",
                "Labels": {"openflare.runner": "standalone"}
            },
            {"Id": "b".repeat(64), "State": "created"}
        ]))
        .unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "ofc-a");
        assert_eq!(parsed[0].id, "a".repeat(64));
        assert!(parsed[0].running);
    }

    #[test]
    fn parses_and_caps_multiplexed_output() {
        let mut body = frame(1, b"abcdef");
        body.extend(frame(2, b"err"));
        let parsed = parse_exec_frames(&body, 4, 2).unwrap();
        assert_eq!(parsed.stdout, b"abcd");
        assert_eq!(parsed.stderr, b"er");
        assert_eq!(parsed.stdout_bytes, 6);
        assert_eq!(parsed.stderr_bytes, 3);
        assert!(parsed.stdout_truncated);
        assert!(parsed.stderr_truncated);
    }

    #[test]
    fn exact_fit_is_not_truncated_and_short_frame_fails() {
        let body = frame(1, b"abc");
        let parsed = parse_exec_frames(&body, 3, 0).unwrap();
        assert_eq!(parsed.stdout, b"abc");
        assert!(!parsed.stdout_truncated);
        assert!(parse_exec_frames(&body[..body.len() - 1], 3, 0).is_err());
    }
}
