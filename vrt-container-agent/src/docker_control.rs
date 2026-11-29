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

const MAX_CONTROL_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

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
        let filters = "{\"label\":[\"vrt.container-agent.network=tenant\"]}";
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
                .and_then(|labels| labels.get("vrt.container-agent.network"))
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
                "vrt.container-agent.network": "tenant"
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
            .and_then(|labels| labels.get("vrt.container-agent.network"))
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

    /// Stop a container. 204 means stopped, 304 means it was already stopped,
    /// and 404 means the object is gone; all three satisfy the reaper's desired
    /// postcondition. Other statuses are ambiguous and therefore errors.
    pub async fn stop_container(&mut self, name: &str, grace_seconds: u64) -> io::Result<()> {
        let path = format!(
            "/containers/{}/stop?t={grace_seconds}",
            percent_encode(name.as_bytes())
        );
        let (status, _body) = self.request("POST", &path).await?;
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
            ""
        } else {
            "\r\nContent-Type: application/json"
        };
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: docker\r\nUser-Agent: vrt-container-agent\r\nConnection: close\r\nContent-Length: {}{content_type}\r\n\r\n",
            body.len()
        );
        stream.write_all(request.as_bytes()).await?;
        stream.write_all(body).await?;
        let mut wire = Vec::new();
        let mut limited = stream.take((MAX_CONTROL_RESPONSE_BYTES + 1) as u64);
        tokio::time::timeout(self.request_timeout, limited.read_to_end(&mut wire))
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

fn parse_response(wire: &[u8]) -> io::Result<(u16, Vec<u8>)> {
    let head_end = wire
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "unterminated HTTP response head",
            )
        })?;
    let head = std::str::from_utf8(&wire[..head_end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "response head was not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|part| part.parse::<u16>().ok())
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "missing HTTP response status")
        })?;
    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            let parsed = value.trim().parse::<usize>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid response content-length",
                )
            })?;
            if content_length
                .replace(parsed)
                .is_some_and(|old| old != parsed)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting response content-length headers",
                ));
            }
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
    let body_wire = &wire[head_end..];
    if chunked {
        decode_chunked_body(body_wire).map(|body| (status, body))
    } else if let Some(length) = content_length {
        if body_wire.len() < length {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short Docker control response body",
            ));
        }
        Ok((status, body_wire[..length].to_vec()))
    } else {
        Ok((status, body_wire.to_vec()))
    }
}

fn decode_chunked_body(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut pos = 0usize;
    let mut body = Vec::new();
    loop {
        let line_end = input[pos..]
            .windows(2)
            .position(|window| window == b"\r\n")
            .map(|offset| pos + offset)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "unterminated chunk size")
            })?;
        let line = std::str::from_utf8(&input[pos..line_end])
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        pos = line_end + 2;
        if size == 0 {
            // Responses produced by Go's Docker API normally have no trailers,
            // but skip them correctly when present.
            loop {
                let trailer_end = input[pos..]
                    .windows(2)
                    .position(|window| window == b"\r\n")
                    .map(|offset| pos + offset)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::UnexpectedEof, "unterminated chunk trailer")
                    })?;
                if trailer_end == pos {
                    return Ok(body);
                }
                pos = trailer_end + 2;
            }
        }
        if input.len() < pos + size + 2 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short chunk body",
            ));
        }
        if &input[pos + size..pos + size + 2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk missing terminating CRLF",
            ));
        }
        body.extend_from_slice(&input[pos..pos + size]);
        pos += size + 2;
    }
}

fn percent_encode(input: &[u8]) -> String {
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

    #[test]
    fn parses_fixed_length_response() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}ignored";
        let (status, body) = parse_response(wire).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{}");
    }

    #[test]
    fn parses_chunked_response() {
        let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
        let (status, body) = parse_response(wire).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, b"{}");
    }

    #[test]
    fn rejects_conflicting_response_framing() {
        let wire =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(parse_response(wire).is_err());
    }

    #[test]
    fn exact_owned_network_shape_requires_canonical_session_and_labels() {
        let name = format!("vrt-{}", "a".repeat(64));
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
}
