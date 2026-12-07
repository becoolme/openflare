//! The Docker operations the runner needs, behind a trait so reconcile can
//! be tested against an in-memory mock that records call order.

use std::collections::BTreeMap;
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
    pub labels: BTreeMap<String, String>,
    pub running: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspected {
    pub running: bool,
    pub exit_code: i64,
    pub started_at: Option<String>,
    /// `HostConfig.Memory`; `None` when unlimited (0).
    pub memory_max_bytes: Option<u64>,
}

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

#[async_trait]
pub trait DockerApi: Send {
    async fn ensure_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()>;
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
    /// One stats sample; a missing container is `Ok(None)`.
    async fn stats(&mut self, name: &str) -> io::Result<Option<RawStats>>;
    /// Raw `GET /containers/{name}/logs` body (stdout+stderr, timestamps,
    /// multiplexed unless the container has a TTY): at most the last `tail`
    /// entries at or after `since_ns` (unix nanoseconds). `Ok(None)` = no
    /// such container.
    async fn logs(
        &mut self,
        name: &str,
        since_ns: u64,
        tail: usize,
    ) -> io::Result<Option<Vec<u8>>> {
        let _ = (name, since_ns, tail);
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

fn status_error(operation: &str, status: u16) -> io::Error {
    io::Error::other(format!("Docker {operation} returned status {status}"))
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

#[async_trait]
impl DockerApi for RealDocker {
    async fn ensure_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()> {
        self.control
            .ensure_image(reference, self.pull_timeout, auth)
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
                labels,
                running,
            });
        }
        Ok(out)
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
        }))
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
        name: &str,
        since_ns: u64,
        tail: usize,
    ) -> io::Result<Option<Vec<u8>>> {
        let path = format!(
            "/containers/{}/logs?stdout=1&stderr=1&timestamps=1&since={}.{:09}&tail={tail}",
            enc(name),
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
        let (status, body) = self
            .call("GET", &format!("/volumes/{}", enc(name)), None)
            .await?;
        match status {
            200 => {}
            404 => return Ok(None),
            _ => return Err(status_error("volume inspect", status)),
        }
        let value = parse(&body, "volume inspect")?;
        Ok(Some(
            value
                .get("Labels")
                .and_then(Value::as_object)
                .map(|labels| {
                    labels
                        .iter()
                        .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string())))
                        .collect()
                })
                .unwrap_or_default(),
        ))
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
        pub running: bool,
        pub exit_code: i64,
        pub archives: Vec<(String, Vec<u8>)>,
    }

    #[derive(Default, Debug)]
    pub struct MockState {
        pub calls: Vec<String>,
        pub containers: BTreeMap<String, MockContainer>,
        pub networks: BTreeMap<String, String>,
        pub volumes: BTreeMap<String, BTreeMap<String, String>>,
        pub image_user: String,
        pub fail_create: bool,
        pub stats: BTreeMap<String, RawStats>,
        pub fail_stats: Vec<String>,
        pub fail_list: bool,
        /// Raw logs body per container (returned whatever `since` is, as
        /// Docker's inclusive `since` may repeat entries).
        pub logs: BTreeMap<String, Vec<u8>>,
        /// Tar body served by `archive_to`, per (container, path).
        pub archive_out: BTreeMap<(String, String), Vec<u8>>,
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

    #[async_trait]
    impl DockerApi for MockDocker {
        async fn ensure_image(&mut self, reference: &str, auth: Option<&str>) -> io::Result<()> {
            self.log(format!("pull {reference} auth={}", auth.is_some()));
            Ok(())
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
            }))
        }
        async fn create(&mut self, name: &str, body: &Value) -> io::Result<()> {
            self.log(format!("create {name}"));
            let mut state = self.state();
            if state.fail_create {
                return Err(io::Error::other("create failed"));
            }
            state.containers.insert(
                name.to_string(),
                MockContainer {
                    body: body.clone(),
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
            let container = state
                .containers
                .get_mut(name)
                .ok_or_else(|| io::Error::other("no such container"))?;
            container.running = true;
            Ok(())
        }
        async fn stop(&mut self, name: &str, _grace: Duration) -> io::Result<()> {
            self.log(format!("stop {name}"));
            if let Some(container) = self.state().containers.get_mut(name) {
                container.running = false;
            }
            Ok(())
        }
        async fn remove(&mut self, name: &str) -> io::Result<()> {
            self.log(format!("remove {name}"));
            self.state().containers.remove(name);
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
        async fn archive_to(
            &mut self,
            name: &str,
            path: &str,
            tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        ) -> io::Result<()> {
            self.log(format!("archive-get {name} {path}"));
            let (body, fail, hang) = {
                let state = self.state();
                if !state.containers.contains_key(name) {
                    return Err(status_error("archive get", 404));
                }
                (
                    state
                        .archive_out
                        .get(&(name.to_string(), path.to_string()))
                        .cloned()
                        .unwrap_or_default(),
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
        async fn logs(
            &mut self,
            name: &str,
            _since_ns: u64,
            _tail: usize,
        ) -> io::Result<Option<Vec<u8>>> {
            let state = self.state();
            if !state.containers.contains_key(name) {
                return Ok(None);
            }
            Ok(Some(state.logs.get(name).cloned().unwrap_or_default()))
        }
    }
}
