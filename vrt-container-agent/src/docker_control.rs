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
            "{method} {path} HTTP/1.1\r\nHost: docker\r\nUser-Agent: vrt-container-agent\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;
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
    fn rejects_conflicting_content_lengths() {
        let wire = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}";
        assert!(parse_response(wire).is_err());
    }
}
