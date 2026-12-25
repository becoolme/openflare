//! Minimal Docker control client used by the agent itself.
//!
//! This client is intentionally separate from the transparent proxy path. It
//! implements only the small control surface needed by the reaper and parses
//! responses fail-closed. One short-lived connection is used per operation;
//! control-plane simplicity is more important here than connection reuse.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

mod http;
mod pull_progress;

use self::http::{parse_response, parse_response_head, parse_status};
use self::pull_progress::{ChunkedProgressDecoder, PullProgressScanner};

const MAX_CONTROL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Extra time allowed, beyond the stop grace itself, for Docker to answer a
/// stop request. Docker holds the stop response until the container exits or
/// the grace elapses and it is killed, so the client timeout must cover the
/// full grace plus a margin for the daemon to reply afterwards.
const STOP_TIMEOUT_MARGIN: Duration = Duration::from_secs(30);

/// Request timeout for a stop with `grace_seconds` of grace: the grace plus
/// [`STOP_TIMEOUT_MARGIN`], but never below the ordinary request timeout.
/// Saturates instead of overflowing on an absurd grace.
fn stop_request_timeout(grace_seconds: u64, request_timeout: Duration) -> Duration {
    Duration::from_secs(grace_seconds)
        .saturating_add(STOP_TIMEOUT_MARGIN)
        .max(request_timeout)
}

#[derive(Clone, Debug)]
pub struct DockerControl {
    upstream_path: PathBuf,
    connect_timeout: Duration,
    request_timeout: Duration,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContainerSummary {
    pub id: String,
    pub names: Vec<String>,
    pub state: String,
    pub session_label: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkSummary {
    pub id: String,
    pub name: String,
    pub session_label: Option<String>,
    pub tenant_network_label: Option<String>,
}

impl NetworkSummary {
    /// Exact shape owned by this agent. Both labels must match, and the network
    /// name must itself be the canonical workerd-session network name. This is
    /// deliberately stricter than presence of the tenant label: cleanup must
    /// never adopt or delete a same-label object whose provenance is ambiguous.
    pub fn exact_owned_shape(&self) -> bool {
        self.tenant_network_label.as_deref() == Some("tenant")
            && self.session_label.as_deref() == Some(self.name.as_str())
            && crate::policy::valid_session_network_name(&self.name)
    }
}

impl ContainerSummary {
    pub fn primary_name(&self) -> Option<String> {
        self.names
            .first()
            .map(|name| name.strip_prefix('/').unwrap_or(name).to_string())
    }
}

impl DockerControl {
    pub fn new(upstream_path: PathBuf, connect_timeout: Duration) -> Self {
        Self {
            upstream_path,
            connect_timeout,
            request_timeout: Duration::from_secs(5),
        }
    }

    pub async fn list_session_containers(
        &mut self,
        session_id: &str,
    ) -> io::Result<Vec<ContainerSummary>> {
        let filters = format!("{{\"label\":[\"dev.workerd.session={session_id}\"]}}");
        let path = format!(
            "/containers/json?all=1&filters={}",
            percent_encode(filters.as_bytes())
        );
        let (status, body) = self.request("GET", &path).await?;
        if status != 200 {
            return Err(io::Error::other(format!(
                "Docker container list returned status {status}"
            )));
        }
        let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker container list was not JSON",
            )
        })?;
        let array = value.as_array().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker container list was not an array",
            )
        })?;
        let mut out = Vec::new();
        for item in array {
            let object = item.as_object().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Docker container entry was not an object",
                )
            })?;
            let labels = object.get("Labels").and_then(serde_json::Value::as_object);
            let session_label = labels
                .and_then(|labels| labels.get("dev.workerd.session"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            // Docker filters are not an authorization boundary. Re-check the
            // exact label client-side so a malformed upstream/filter interaction
            // cannot widen the reaper's scope.
            if session_label.as_deref() != Some(session_id) {
                continue;
            }
            let id = object
                .get("Id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let state = object
                .get("State")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_string();
            let names = object
                .get("Names")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Docker container Names was not an array",
                    )
                })?
                .iter()
                .map(|name| {
                    name.as_str().map(str::to_string).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Docker container name was not a string",
                        )
                    })
                })
                .collect::<io::Result<Vec<_>>>()?;
            out.push(ContainerSummary {
                id,
                names,
                state,
                session_label,
            });
        }
        Ok(out)
    }

    /// List Docker networks carrying the agent's tenant-network label. Docker
    /// label filters are not trusted as an authorization boundary; exact label
    /// and name shape are re-checked client-side before cleanup uses an entry.
    pub async fn list_tenant_networks(&mut self) -> io::Result<Vec<NetworkSummary>> {
        let filters = "{\"label\":[\"of.container-agent.network=tenant\"]}";
        let path = format!("/networks?filters={}", percent_encode(filters.as_bytes()));
        let (status, body) = self.request("GET", &path).await?;
        if status != 200 {
            return Err(io::Error::other(format!(
                "Docker network list returned status {status}"
            )));
        }
        let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker network list was not JSON",
            )
        })?;
        let array = value.as_array().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker network list was not an array",
            )
        })?;
        let mut out = Vec::new();
        for item in array {
            let object = item.as_object().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Docker network entry was not an object",
                )
            })?;
            let id = object
                .get("Id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Docker network Id was not a string",
                    )
                })?
                .to_string();
            let name = object
                .get("Name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Docker network Name was not a string",
                    )
                })?
                .to_string();
            let labels = object.get("Labels").and_then(serde_json::Value::as_object);
            let tenant_network_label = labels
                .and_then(|labels| labels.get("of.container-agent.network"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            if tenant_network_label.as_deref() != Some("tenant") {
                continue;
            }
            let session_label = labels
                .and_then(|labels| labels.get("dev.workerd.session"))
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            out.push(NetworkSummary {
                id,
                name,
                session_label,
                tenant_network_label,
            });
        }
        Ok(out)
    }

    /// Remove a network by immutable Docker ID rather than by name. If a stale
    /// network is deleted and recreated between list and delete, the new object
    /// receives a different ID and must not be removed by this cleanup pass.
    pub async fn remove_network(&mut self, id: &str) -> io::Result<()> {
        let path = format!("/networks/{}", percent_encode(id.as_bytes()));
        let (status, _body) = self.request("DELETE", &path).await?;
        if matches!(status, 204 | 404) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "Docker tenant network delete returned status {status}"
        )))
    }

    /// Ensure the per-session bridge network exists and is owned by this
    /// agent. Network names are derived from the workerd session, never from
    /// tenant-controlled input; an existing same-name network without the exact
    /// ownership labels is a configuration/attack error, not something to adopt.
    pub async fn ensure_tenant_network(
        &mut self,
        name: &str,
        session_id: &str,
    ) -> io::Result<String> {
        if self.inspect_network(name).await?.is_some() {
            return self.validate_tenant_network(name, session_id).await;
        }
        let body = serde_json::json!({
            "Name": name,
            "Driver": "bridge",
            "Internal": false,
            "EnableIPv6": false,
            "CheckDuplicate": true,
            "Labels": {
                "dev.workerd.session": session_id,
                "of.container-agent.network": "tenant"
            }
        });
        let path = "/networks/create".to_string();
        let (status, response) = self
            .request_with_body("POST", &path, body.to_string().as_bytes())
            .await?;
        if status == 409 {
            return self.validate_tenant_network(name, session_id).await;
        }
        if status != 201 && status != 200 {
            return Err(io::Error::other(format!(
                "Docker tenant network create returned status {status}: {}",
                String::from_utf8_lossy(&response)
            )));
        }
        self.validate_tenant_network(name, session_id).await
    }

    async fn validate_tenant_network(
        &mut self,
        name: &str,
        session_id: &str,
    ) -> io::Result<String> {
        let network = self
            .inspect_network(name)
            .await?
            .ok_or_else(|| io::Error::other("Docker tenant network missing after create"))?;
        let driver = network.get("Driver").and_then(serde_json::Value::as_str);
        let labels = network.get("Labels").and_then(serde_json::Value::as_object);
        let owned = labels
            .and_then(|labels| labels.get("of.container-agent.network"))
            .and_then(serde_json::Value::as_str)
            == Some("tenant")
            && labels
                .and_then(|labels| labels.get("dev.workerd.session"))
                .and_then(serde_json::Value::as_str)
                == Some(session_id);
        if driver != Some("bridge") || !owned {
            return Err(io::Error::other(
                "same-name Docker network exists without exact tenant ownership shape",
            ));
        }
        let id = network
            .get("Id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Docker tenant network Id was not a string",
                )
            })?;
        Ok(id.to_string())
    }

    async fn inspect_network(&mut self, name: &str) -> io::Result<Option<serde_json::Value>> {
        let path = format!("/networks/{}", percent_encode(name.as_bytes()));
        let (status, body) = self.request("GET", &path).await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(io::Error::other(format!(
                "Docker network inspect returned status {status}"
            )));
        }
        let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker network inspect was not JSON",
            )
        })?;
        if value.get("Name").and_then(serde_json::Value::as_str) != Some(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker network inspect name mismatch",
            ));
        }
        Ok(Some(value))
    }

    /// Ensure an exact immutable image reference is present in the local Docker
    /// image store. Presence is accepted only when Docker reports the same
    /// digest and Docker-normalized registry/repository identity in
    /// `RepoDigests`; an image ID, tag match, or same-digest entry from a
    /// different repository is not authority for a digest-pinned tenant reference.
    pub async fn ensure_image(
        &mut self,
        reference: &str,
        pull_timeout: Duration,
        registry_auth: Option<&str>,
    ) -> io::Result<()> {
        if !of_config::valid_digest_image_reference(reference) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "container image reference must be immutable digest form",
            ));
        }
        if self.image_present(reference).await? {
            return Ok(());
        }
        self.pull_image(reference, pull_timeout, registry_auth)
            .await?;
        if self.image_present(reference).await? {
            return Ok(());
        }
        Err(io::Error::other(
            "Docker image pull completed without the exact digest reference",
        ))
    }

    /// Pull `reference` from the registry unconditionally (no local-presence
    /// short-circuit) and require the exact digest afterwards. Used where the
    /// pull is the proof that the given registry authority can read the image.
    pub(crate) async fn pull_exact_image(
        &mut self,
        reference: &str,
        pull_timeout: Duration,
        registry_auth: Option<&str>,
    ) -> io::Result<()> {
        if !of_config::valid_digest_image_reference(reference) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "container image reference must be immutable digest form",
            ));
        }
        self.pull_image(reference, pull_timeout, registry_auth)
            .await?;
        if self.image_present(reference).await? {
            return Ok(());
        }
        Err(io::Error::other(
            "Docker image pull completed without the exact digest reference",
        ))
    }

    async fn image_present(&mut self, reference: &str) -> io::Result<bool> {
        let Some(image) = self.inspect_image(reference).await? else {
            return Ok(false);
        };
        let Some(repo_digests) = image
            .get("RepoDigests")
            .and_then(serde_json::Value::as_array)
        else {
            return Ok(false);
        };
        let Some(expected) = of_config::normalized_image_identity(reference) else {
            return Ok(false);
        };
        Ok(repo_digests.iter().any(|value| {
            value
                .as_str()
                .and_then(of_config::normalized_image_identity)
                .is_some_and(|actual| actual == expected)
        }))
    }

    async fn inspect_image(&mut self, reference: &str) -> io::Result<Option<serde_json::Value>> {
        let path = format!("/images/{}/json", percent_encode(reference.as_bytes()));
        let (status, body) = self.request("GET", &path).await?;
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            return Err(io::Error::other(format!(
                "Docker image inspect returned status {status}"
            )));
        }
        let value: serde_json::Value = serde_json::from_slice(&body).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker image inspect was not JSON",
            )
        })?;
        Ok(Some(value))
    }

    /// Pull an exact immutable reference. Docker can report a pull failure as
    /// a JSON object inside a successful response's progress stream, so the
    /// incrementally decoded stream is checked before local digest evidence is
    /// accepted. This matters even when the digest was already cached: a
    /// forced migration pull must not turn a streamed registry failure into
    /// success merely because the image is present.
    async fn pull_image(
        &mut self,
        reference: &str,
        timeout: Duration,
        registry_auth: Option<&str>,
    ) -> io::Result<()> {
        let path = format!(
            "/images/create?fromImage={}&quiet=1",
            percent_encode(reference.as_bytes())
        );
        let (status, body) = self
            .request_streaming("POST", &path, &[], timeout, registry_auth)
            .await?;
        if status == 200 {
            return Ok(());
        }
        // A registry/Docker error body is untrusted and may echo request
        // material. Authenticated pulls therefore redact detail entirely;
        // anonymous pulls retain only bounded diagnostics.
        let detail = if registry_auth.is_some() {
            "<redacted authenticated pull error>".to_string()
        } else {
            let detail = String::from_utf8_lossy(&body);
            let detail = detail.trim();
            truncate_utf8_bytes(detail, 512).to_string()
        };
        Err(io::Error::other(format!(
            "Docker image pull returned status {status}: {detail}"
        )))
    }

    /// Send a request whose successful response body is pull-progress output.
    /// The response head, one progress line and one chunk stay bounded while
    /// the stream is decoded incrementally, so verbose successful pulls are
    /// not capped. Non-success bodies remain bounded and use the normal
    /// response decoder for diagnostics.
    async fn request_streaming(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        timeout: Duration,
        registry_auth: Option<&str>,
    ) -> io::Result<(u16, Vec<u8>)> {
        let connect = UnixStream::connect(&self.upstream_path);
        let mut stream = match tokio::time::timeout(self.connect_timeout, connect).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out connecting to Docker control socket",
                ));
            }
        };
        let operation = async {
            let content_type = if body.is_empty() {
                ""
            } else {
                "\r\nContent-Type: application/json"
            };
            let auth_header = registry_auth
                .map(|value| format!("\r\nX-Registry-Auth: {value}"))
                .unwrap_or_default();
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: docker\r\nUser-Agent: of-container-agent\r\nConnection: close\r\nContent-Length: {}{content_type}{auth_header}\r\n\r\n",
                body.len()
            );
            stream.write_all(request.as_bytes()).await?;
            stream.write_all(body).await?;

            const MAX_RESPONSE_HEAD_BYTES: usize = 16 * 1024;
            let mut head_wire = Vec::new();
            let mut buffer = [0u8; 8192];
            let head_end = loop {
                let read = stream.read(&mut buffer).await?;
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "Docker streaming response closed before response head",
                    ));
                }
                head_wire.extend_from_slice(&buffer[..read]);
                if let Some(head_end) = head_wire
                    .windows(4)
                    .position(|window| window == b"\r\n\r\n")
                    .map(|pos| pos + 4)
                {
                    break head_end;
                }
                // Body bytes can share the final head read. Allow one extra
                // buffer while scanning, then enforce the exact head bound
                // after the split.
                if head_wire.len() > MAX_RESPONSE_HEAD_BYTES + buffer.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Docker streaming response head exceeded bounded size",
                    ));
                }
            };
            let initial_body = head_wire.split_off(head_end);
            if head_wire.len() > MAX_RESPONSE_HEAD_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Docker streaming response head exceeded bounded size",
                ));
            }
            let (status, content_length, chunked) = parse_response_head(&head_wire)?;
            if (200..300).contains(&status) {
                let mut scanner = PullProgressScanner::default();
                if chunked {
                    let mut decoder = ChunkedProgressDecoder::default();
                    decoder.push(&initial_body, &mut scanner)?;
                    while !decoder.done && scanner.error.is_none() {
                        let read = stream.read(&mut buffer).await?;
                        if read == 0 {
                            break;
                        }
                        decoder.push(&buffer[..read], &mut scanner)?;
                    }
                    if scanner.error.is_none() {
                        decoder.finish()?;
                    }
                } else if let Some(length) = content_length {
                    let mut remaining = length;
                    let initial = initial_body.len().min(remaining);
                    scanner.push(&initial_body[..initial])?;
                    remaining -= initial;
                    while remaining > 0 && scanner.error.is_none() {
                        let read = stream.read(&mut buffer).await?;
                        if read == 0 {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "short Docker pull progress body",
                            ));
                        }
                        let take = read.min(remaining);
                        scanner.push(&buffer[..take])?;
                        remaining -= take;
                    }
                } else {
                    scanner.push(&initial_body)?;
                    while scanner.error.is_none() {
                        let read = stream.read(&mut buffer).await?;
                        if read == 0 {
                            break;
                        }
                        scanner.push(&buffer[..read])?;
                    }
                }
                if let Some(detail) = scanner.finish()? {
                    // Streamed registry detail is untrusted. Keep
                    // authenticated pulls fail-closed without copying
                    // registry-controlled text into logs or migration errors.
                    let detail = if registry_auth.is_some() {
                        "<redacted authenticated pull error>".to_string()
                    } else {
                        truncate_utf8_bytes(detail.trim(), 512).to_string()
                    };
                    return Err(io::Error::other(format!(
                        "Docker image pull failed: {detail}"
                    )));
                }
                return Ok((status, Vec::new()));
            }

            let mut body_wire = initial_body;
            loop {
                let read = stream.read(&mut buffer).await?;
                if read == 0 {
                    break;
                }
                if body_wire.len() + read > MAX_CONTROL_RESPONSE_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Docker streaming response exceeded bounded size",
                    ));
                }
                body_wire.extend_from_slice(&buffer[..read]);
            }
            let mut wire = head_wire;
            wire.extend_from_slice(&body_wire);
            parse_response(&wire)
        };
        tokio::time::timeout(timeout, operation)
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out waiting for Docker streaming response",
                )
            })?
    }

    /// Stop a container. 204 means stopped, 304 means it was already stopped,
    /// and 404 means the object is gone; all three satisfy the reaper's desired
    /// postcondition. Other statuses are ambiguous and therefore errors. The
    /// request waits out the full `grace_seconds` grace (plus a margin)
    /// because Docker sends no stop response until the container exits or
    /// the grace elapses.
    pub async fn stop_container(&mut self, name: &str, grace_seconds: u64) -> io::Result<()> {
        let path = format!(
            "/containers/{}/stop?t={grace_seconds}",
            percent_encode(name.as_bytes())
        );
        // Docker does not answer until the container has exited or the grace
        // has elapsed, so the fixed request timeout would spuriously fail
        // every stop whose shutdown outlasts it (and the caller would then
        // force-remove a still-shutting-down container). Wait out the grace
        // plus a margin instead.
        let timeout = stop_request_timeout(grace_seconds, self.request_timeout);
        let (status, _body) = self
            .request_typed("POST", &path, "application/json", &[], timeout)
            .await?;
        if matches!(status, 204 | 304 | 404) {
            return Ok(());
        }
        Err(io::Error::other(format!(
            "Docker stop for a scoped container returned status {status}"
        )))
    }

    async fn request(&mut self, method: &str, path: &str) -> io::Result<(u16, Vec<u8>)> {
        self.request_with_body(method, path, &[]).await
    }

    async fn request_with_body(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> io::Result<(u16, Vec<u8>)> {
        let timeout = self.request_timeout;
        self.request_typed(method, path, "application/json", body, timeout)
            .await
    }

    /// Generic bounded control request used by the standalone runner. The
    /// caller owns path construction (and therefore percent-encoding of any
    /// identifier) and must parse the response fail-closed.
    pub(crate) async fn call(
        &mut self,
        method: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
        timeout: Duration,
    ) -> io::Result<(u16, Vec<u8>)> {
        self.request_typed(method, path, content_type, body, timeout)
            .await
    }

    /// `PUT` a potentially large local file with an exact content length,
    /// then parse the bounded response. `idle` bounds every individual file
    /// read/socket write/read rather than the total size, so restoring a large
    /// volume does not hit a fixed total timeout merely because it is big.
    pub(crate) async fn stream_put_file(
        &mut self,
        path: &str,
        file_path: &std::path::Path,
        content_type: &str,
        idle: Duration,
    ) -> io::Result<u16> {
        const CHUNK: usize = 64 * 1024;
        let mut file = tokio::fs::File::open(file_path).await?;
        let len = file.metadata().await?.len();
        let connect = UnixStream::connect(&self.upstream_path);
        let mut stream = match tokio::time::timeout(self.connect_timeout, connect).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out connecting to Docker control socket",
                ));
            }
        };
        let request = format!(
            "PUT {path} HTTP/1.1\r\nHost: docker\r\nUser-Agent: of-container-agent\r\nConnection: close\r\nContent-Type: {content_type}\r\nContent-Length: {len}\r\n\r\n"
        );
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "Docker upload stalled");
        tokio::time::timeout(idle, stream.write_all(request.as_bytes()))
            .await
            .map_err(|_| timed_out())??;
        let mut buf = vec![0u8; CHUNK];
        loop {
            let read = tokio::time::timeout(idle, file.read(&mut buf))
                .await
                .map_err(|_| timed_out())??;
            if read == 0 {
                break;
            }
            tokio::time::timeout(idle, stream.write_all(&buf[..read]))
                .await
                .map_err(|_| timed_out())??;
        }
        let mut wire = Vec::new();
        let mut limited = stream.take((MAX_CONTROL_RESPONSE_BYTES + 1) as u64);
        let read = tokio::time::timeout(idle, limited.read_to_end(&mut wire))
            .await
            .map_err(|_| timed_out())??;
        if read > MAX_CONTROL_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker upload response exceeded bounded size",
            ));
        }
        let (status, _) = parse_response(&wire)?;
        Ok(status)
    }

    /// `GET` whose 200 body is forwarded, de-framed, to `tx` in bounded
    /// chunks (the bounded channel is the back-pressure). The response head
    /// and any non-200 body stay bounded. `idle` limits every single read, so
    /// an arbitrarily large but progressing body never times out while a
    /// stalled one does. Returns the status; for a non-200 status nothing is
    /// sent.
    pub(crate) async fn stream_get(
        &mut self,
        path: &str,
        idle: Duration,
        tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
    ) -> io::Result<u16> {
        use tokio::io::AsyncBufReadExt;
        const CHUNK: usize = 64 * 1024;
        const MAX_HEAD: usize = 16 * 1024;
        let connect = UnixStream::connect(&self.upstream_path);
        let mut stream = match tokio::time::timeout(self.connect_timeout, connect).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out connecting to Docker control socket",
                ));
            }
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: docker\r\nUser-Agent: of-container-agent\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
        let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "Docker stream stalled");
        let mut reader = tokio::io::BufReader::with_capacity(CHUNK, stream);

        // Head, line by line, bounded.
        let mut head = Vec::new();
        loop {
            let before = head.len();
            let read = tokio::time::timeout(idle, reader.read_until(b'\n', &mut head))
                .await
                .map_err(|_| timed_out())??;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Docker stream closed before response head",
                ));
            }
            if head.len() > MAX_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Docker stream response head exceeded bounded size",
                ));
            }
            if &head[before..] == b"\r\n" {
                break;
            }
        }
        let status = parse_status(&head)?;
        if status != 200 {
            let mut rest = Vec::new();
            let mut limited = (&mut reader).take(MAX_CONTROL_RESPONSE_BYTES as u64);
            let _ = tokio::time::timeout(idle, limited.read_to_end(&mut rest)).await;
            return Ok(status);
        }
        let head_text = std::str::from_utf8(&head)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response head not UTF-8"))?;
        let mut content_length: Option<u64> = None;
        let mut chunked = false;
        for line in head_text.split("\r\n").skip(1) {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = Some(value.trim().parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid content-length")
                })?);
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding") {
                if !value.trim().eq_ignore_ascii_case("chunked") {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "unsupported response transfer-encoding",
                    ));
                }
                chunked = true;
            }
        }
        if chunked && content_length.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "conflicting response body framing",
            ));
        }
        let mut buffer = vec![0u8; CHUNK];
        // Copies exactly `remaining` bytes (or to EOF when `None`).
        async fn pump<R: tokio::io::AsyncRead + Unpin>(
            reader: &mut R,
            mut remaining: Option<u64>,
            buffer: &mut [u8],
            idle: Duration,
            tx: &tokio::sync::mpsc::Sender<Vec<u8>>,
        ) -> io::Result<()> {
            loop {
                let want = match remaining {
                    Some(0) => return Ok(()),
                    Some(left) => buffer.len().min(left as usize),
                    None => buffer.len(),
                };
                let read = tokio::time::timeout(idle, reader.read(&mut buffer[..want]))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "Docker stream stalled")
                    })??;
                if read == 0 {
                    return match remaining {
                        None => Ok(()),
                        Some(_) => Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "short Docker stream body",
                        )),
                    };
                }
                if let Some(left) = remaining.as_mut() {
                    *left -= read as u64;
                }
                tx.send(buffer[..read].to_vec())
                    .await
                    .map_err(|_| io::Error::other("stream consumer went away"))?;
            }
        }
        if !chunked {
            pump(&mut reader, content_length, &mut buffer, idle, tx).await?;
            return Ok(status);
        }
        loop {
            let mut line = Vec::new();
            let read =
                tokio::time::timeout(idle, (&mut reader).take(1024).read_until(b'\n', &mut line))
                    .await
                    .map_err(|_| timed_out())??;
            if read == 0 || !line.ends_with(b"\r\n") {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unterminated chunk size",
                ));
            }
            let text = std::str::from_utf8(&line[..line.len() - 2])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
            let size = u64::from_str_radix(text.split(';').next().unwrap_or_default().trim(), 16)
                .map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size")
            })?;
            if size == 0 {
                // Trailers (normally none) end with an empty line.
                loop {
                    let mut trailer = Vec::new();
                    let read = tokio::time::timeout(
                        idle,
                        (&mut reader).take(8 * 1024).read_until(b'\n', &mut trailer),
                    )
                    .await
                    .map_err(|_| timed_out())??;
                    if read == 0 || trailer == b"\r\n" {
                        return Ok(status);
                    }
                }
            }
            pump(&mut reader, Some(size), &mut buffer, idle, tx).await?;
            let mut crlf = [0u8; 2];
            tokio::time::timeout(idle, reader.read_exact(&mut crlf))
                .await
                .map_err(|_| timed_out())??;
            if &crlf != b"\r\n" {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "chunk missing terminating CRLF",
                ));
            }
        }
    }

    async fn request_typed(
        &mut self,
        method: &str,
        path: &str,
        content_type: &str,
        body: &[u8],
        request_timeout: Duration,
    ) -> io::Result<(u16, Vec<u8>)> {
        let connect = UnixStream::connect(&self.upstream_path);
        let mut stream = match tokio::time::timeout(self.connect_timeout, connect).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out connecting to Docker control socket",
                ));
            }
        };
        let content_type = if body.is_empty() {
            String::new()
        } else {
            format!("\r\nContent-Type: {content_type}")
        };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: docker\r\nUser-Agent: of-container-agent\r\nConnection: close\r\nContent-Length: {}{content_type}\r\n\r\n",
            body.len()
        );
        stream.write_all(request.as_bytes()).await?;
        stream.write_all(body).await?;
        let mut wire = Vec::new();
        let mut limited = stream.take((MAX_CONTROL_RESPONSE_BYTES + 1) as u64);
        tokio::time::timeout(request_timeout, limited.read_to_end(&mut wire))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out reading Docker control response",
                )
            })??;
        if wire.len() > MAX_CONTROL_RESPONSE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker control response exceeded bounded size",
            ));
        }
        parse_response(&wire)
    }
}

fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> &str {
    if input.len() <= max_bytes {
        return input;
    }
    let mut end = max_bytes;
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    &input[..end]
}

pub(crate) fn percent_encode(input: &[u8]) -> String {
    let mut out = String::new();
    for byte in input {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(*byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn read_request_head(stream: &mut tokio::net::UnixStream) -> String {
        let mut out = Vec::new();
        let mut byte = [0u8; 1];
        while !out.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            out.push(byte[0]);
            assert!(out.len() <= 16 * 1024);
        }
        String::from_utf8(out).unwrap()
    }

    fn fixed_response(status: u16, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn chunked_response(status: u16, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status} X\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
            body.len()
        )
        .into_bytes()
    }

    fn inspect_body(reference: &str) -> String {
        serde_json::json!({"RepoDigests": [reference]}).to_string()
    }

    fn image_reference() -> String {
        format!("registry.example/app@sha256:{}", "a".repeat(64))
    }

    #[tokio::test]
    async fn exact_repo_digest_hit_does_not_pull() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let reference = image_reference();
        let response_reference = reference.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request_head(&mut stream).await;
            let body = inspect_body(&response_reference);
            stream.write_all(&fixed_response(200, &body)).await.unwrap();
            request
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        docker
            .ensure_image(&reference, Duration::from_secs(1), None)
            .await
            .unwrap();
        let request = server.await.unwrap();
        assert!(request.starts_with(&format!(
            "GET /images/{}/json ",
            percent_encode(reference.as_bytes())
        )));
    }

    #[tokio::test]
    async fn missing_image_pulls_by_exact_reference_then_reinspects() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let reference = image_reference();
        let response_reference = reference.clone();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for index in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                requests.push(read_request_head(&mut stream).await);
                let response = match index {
                    0 => fixed_response(404, "{}"),
                    1 => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
                    .to_vec(),
                    _ => fixed_response(200, &inspect_body(&response_reference)),
                };
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            requests
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        docker
            .ensure_image(&reference, Duration::from_secs(1), None)
            .await
            .unwrap();
        let requests = server.await.unwrap();
        assert!(requests[1].starts_with(&format!(
            "POST /images/create?fromImage={}&quiet=1 ",
            percent_encode(reference.as_bytes())
        )));
    }

    #[tokio::test]
    async fn registry_auth_is_sent_only_on_the_brokered_pull_request() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let reference = image_reference();
        let response_reference = reference.clone();
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for index in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                requests.push(read_request_head(&mut stream).await);
                let response = match index {
                    0 => fixed_response(404, "{}"),
                    1 => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
                    .to_vec(),
                    _ => fixed_response(200, &inspect_body(&response_reference)),
                };
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
            requests
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        docker
            .ensure_image(&reference, Duration::from_secs(1), Some("dGVzdA=="))
            .await
            .unwrap();
        let requests = server.await.unwrap();
        assert!(!requests[0].contains("X-Registry-Auth"));
        assert!(requests[1].contains("\r\nX-Registry-Auth: dGVzdA==\r\n"));
        assert!(!requests[2].contains("X-Registry-Auth"));
    }

    #[tokio::test]
    async fn pull_error_status_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            for index in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_request_head(&mut stream).await;
                let response = if index == 0 {
                    fixed_response(404, "{}")
                } else {
                    fixed_response(500, "{\"message\":\"registry unavailable\"}")
                };
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        let error = docker
            .ensure_image(&image_reference(), Duration::from_secs(1), None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("status 500"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn streamed_pull_error_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request_head(&mut stream).await;
            let body = "{\"status\":\"Pulling\"}\n{\"errorDetail\":{\"message\":\"denied\"},\"error\":\"denied\"}\n";
            stream
                .write_all(&chunked_response(200, body))
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        let error = docker
            .pull_exact_image(&image_reference(), Duration::from_secs(1), None)
            .await
            .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("Docker image pull failed"), "{text}");
        assert!(text.contains("denied"), "{text}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn streamed_authenticated_pull_error_is_redacted() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request_head(&mut stream).await;
            let body = "{\"errorDetail\":{\"message\":\"registry echoed secret-material\"},\"error\":\"registry echoed secret-material\"}\n";
            stream
                .write_all(&chunked_response(200, body))
                .await
                .unwrap();
            stream.shutdown().await.unwrap();
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        let error = docker
            .pull_exact_image(&image_reference(), Duration::from_secs(1), Some("dGVzdA=="))
            .await
            .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("redacted authenticated pull error"), "{text}");
        assert!(!text.contains("secret-material"), "{text}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn authenticated_pull_error_redacts_registry_controlled_detail() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            for index in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_request_head(&mut stream).await;
                let response = if index == 0 {
                    fixed_response(404, "{}")
                } else {
                    fixed_response(500, "echoed-secret-material")
                };
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        let error = docker
            .ensure_image(&image_reference(), Duration::from_secs(1), Some("dGVzdA=="))
            .await
            .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("redacted authenticated pull error"));
        assert!(!text.contains("echoed-secret-material"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn successful_pull_without_exact_digest_evidence_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            for index in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_request_head(&mut stream).await;
                let response = match index {
                    0 => fixed_response(404, "{}"),
                    1 => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n"
                    .to_vec(),
                    _ => fixed_response(200, "{\"RepoDigests\":[]}"),
                };
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        let error = docker
            .ensure_image(&image_reference(), Duration::from_secs(1), None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("exact digest reference"));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn successful_pull_progress_is_not_capped_by_verbose_output_size() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let reference = image_reference();
        let response_reference = reference.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request_head(&mut stream).await;
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            let line = "{\"status\":\"Downloading\",\"progressDetail\":{\"current\":1024,\"total\":2048}}\n";
            let progress = line.repeat(70_000);
            assert!(progress.len() > MAX_CONTROL_RESPONSE_BYTES);
            for chunk in progress.as_bytes().chunks(256 * 1024) {
                stream
                    .write_all(format!("{:x}\r\n", chunk.len()).as_bytes())
                    .await
                    .unwrap();
                stream.write_all(chunk).await.unwrap();
                stream.write_all(b"\r\n").await.unwrap();
            }
            stream.write_all(b"0\r\n\r\n").await.unwrap();
            stream.shutdown().await.unwrap();

            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_request_head(&mut stream).await;
            let body = inspect_body(&response_reference);
            stream.write_all(&fixed_response(200, &body)).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        docker
            .pull_exact_image(&reference, Duration::from_secs(5), None)
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[test]
    fn exact_owned_network_shape_requires_canonical_session_and_labels() {
        let name = format!("of-{}", "a".repeat(64));
        let owned = |session: Option<&str>, marker: Option<&str>, network_name: &str| {
            NetworkSummary {
                id: "network-id".to_string(),
                name: network_name.to_string(),
                session_label: session.map(str::to_string),
                tenant_network_label: marker.map(str::to_string),
            }
            .exact_owned_shape()
        };
        assert!(owned(Some(&name), Some("tenant"), &name));
        assert!(!owned(Some("other"), Some("tenant"), &name));
        assert!(!owned(Some(&name), Some("other"), &name));
        assert!(!owned(Some("bridge"), Some("tenant"), "bridge"));
    }

    #[test]
    fn rejects_conflicting_content_lengths() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}";
        assert!(parse_response(wire).is_err());
    }

    #[test]
    fn stop_timeout_covers_the_whole_grace_plus_a_margin() {
        let base = Duration::from_secs(5);
        // The stop defaults (10s, and 60s for volume containers) and larger
        // operator-configured graces must all outwait the old fixed 5s.
        assert_eq!(stop_request_timeout(0, base), Duration::from_secs(30));
        assert_eq!(stop_request_timeout(10, base), Duration::from_secs(40));
        assert_eq!(stop_request_timeout(60, base), Duration::from_secs(90));
        assert_eq!(stop_request_timeout(120, base), Duration::from_secs(150));
        // A longer ordinary request timeout is never shortened.
        assert_eq!(
            stop_request_timeout(0, Duration::from_secs(45)),
            Duration::from_secs(45)
        );
        // An absurd grace saturates instead of overflowing.
        assert_eq!(stop_request_timeout(u64::MAX, base), Duration::MAX);
    }

    #[tokio::test]
    async fn stop_waits_out_a_grace_longer_than_the_request_timeout() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let request = read_request_head(&mut stream).await;
            // Docker holds the stop response while the container shuts down.
            // Answer well after the (deliberately tiny, see below) fixed
            // request timeout, but comfortably within grace plus margin.
            tokio::time::sleep(Duration::from_secs(1)).await;
            stream.write_all(&fixed_response(204, "")).await.unwrap();
            request
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        // Shrink the ordinary timeout so the test does not have to outwait
        // the production 5s: the old fixed-timeout path would give up long
        // before the delayed 204 arrives.
        docker.request_timeout = Duration::from_millis(100);
        docker.stop_container("of-test", 10).await.unwrap();
        let request = server.await.unwrap();
        assert!(request.starts_with("POST /containers/of-test/stop?t=10 "));
    }

    #[tokio::test]
    async fn multibyte_pull_error_truncates_without_panicking() {
        let root = tempfile::tempdir().unwrap();
        let socket = root.path().join("docker.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let mut detail = "x".repeat(511);
        detail.push('\u{1000}');
        detail.push_str("tail");
        let server = tokio::spawn(async move {
            for index in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = read_request_head(&mut stream).await;
                let response = if index == 0 {
                    fixed_response(404, "{}")
                } else {
                    fixed_response(500, &detail)
                };
                stream.write_all(&response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        let mut docker = DockerControl::new(socket, Duration::from_millis(100));
        let error = docker
            .ensure_image(&image_reference(), Duration::from_secs(1), None)
            .await
            .unwrap_err();
        let text = error.to_string();
        assert!(text.contains("status 500"));
        assert!(!text.contains('\u{1000}'));
        server.await.unwrap();
    }
}
