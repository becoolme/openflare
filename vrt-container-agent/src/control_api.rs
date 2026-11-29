//! Local control API used by the vrt-host/container shim.
//!
//! This is intentionally not part of the Docker API socket: workerd must not
//! be able to mint activity for itself merely by speaking Docker protocol. The
//! socket is filesystem-protected today; M2 identity injection replaces peer
//! filesystem trust with authenticated tenant/infrastructure identity.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;

use crate::reaper::{valid_activity_base, ActivityTracker};

const MAX_HEAD_BYTES: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CONTROL_CONNECTIONS: usize = 32;

pub async fn serve_control(
    listener: UnixListener,
    tracker: ActivityTracker,
    max_body_bytes: usize,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            accept_result = listener.accept() => {
                match accept_result {
                    Ok((stream, _)) => {
                        if tasks.len() >= MAX_CONTROL_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        let tracker = tracker.clone();
                        tasks.spawn(async move {
                            if let Err(error) = handle_connection(stream, tracker, max_body_bytes).await {
                                tracing::debug!(error = %error, "control connection failed");
                            }
                        });
                    }
                    Err(error) => {
                        tracing::warn!(error = %error, "control socket accept failed");
                    }
                }
            }
            join_result = tasks.join_next(), if !tasks.is_empty() => {
                if let Some(Err(error)) = join_result {
                    tracing::warn!(error = %error, "control task join failed");
                }
            }
        }
    }

    let drain = async {
        while let Some(result) = tasks.join_next().await {
            if let Err(error) = result {
                tracing::debug!(error = %error, "control task join failed during shutdown");
            }
        }
    };
    if tokio::time::timeout(Duration::from_secs(2), drain)
        .await
        .is_err()
    {
        tasks.abort_all();
    }
}

async fn handle_connection(
    mut stream: UnixStream,
    tracker: ActivityTracker,
    max_body_bytes: usize,
) -> io::Result<()> {
    let (head, head_len, initial) = read_head(&mut stream).await?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut request = httparse::Request::new(&mut headers);
    request
        .parse(&head[..head_len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed control request"))?;
    let method = request.method.unwrap_or_default();
    let path = request.path.unwrap_or_default();

    if method == "GET" && path == "/v1/health" {
        return write_json(&mut stream, 200, "{\"ok\":true}").await;
    }
    if method != "POST" || path != "/v1/activity" {
        return write_json(&mut stream, 404, "{\"error\":\"not found\"}").await;
    }

    let content_lengths = request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("content-length"))
        .count();
    let has_transfer_encoding = request
        .headers
        .iter()
        .any(|header| header.name.eq_ignore_ascii_case("transfer-encoding"));
    if content_lengths != 1 || has_transfer_encoding {
        return write_json(&mut stream, 400, "{\"error\":\"invalid body framing\"}").await;
    }
    let content_length = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("content-length"))
        .and_then(|header| std::str::from_utf8(header.value).ok())
        .and_then(|value| value.trim().parse::<usize>().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid content-length"))?;
    if content_length == 0 || content_length > max_body_bytes {
        return write_json(&mut stream, 413, "{\"error\":\"body too large\"}").await;
    }

    let mut body = initial;
    while body.len() < content_length {
        let mut chunk = [0u8; 4096];
        let read = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control body read timeout"))??;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside control body",
            ));
        }
        body.extend_from_slice(&chunk[..read]);
        if body.len() > max_body_bytes {
            return write_json(&mut stream, 413, "{\"error\":\"body too large\"}").await;
        }
    }
    body.truncate(content_length);

    let value: serde_json::Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => return write_json(&mut stream, 400, "{\"error\":\"invalid JSON\"}").await,
    };
    let container = value
        .as_object()
        .and_then(|object| object.get("container"))
        .and_then(serde_json::Value::as_str);
    let Some(container) = container.filter(|name| valid_activity_base(name)) else {
        return write_json(&mut stream, 400, "{\"error\":\"invalid container\"}").await;
    };
    tracker.record(container);
    write_json(&mut stream, 200, "{\"ok\":true}").await
}

async fn read_head(stream: &mut UnixStream) -> io::Result<(Vec<u8>, usize, Vec<u8>)> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = raw
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|pos| pos + 4)
        {
            let initial = raw[pos..].to_vec();
            return Ok((raw, pos, initial));
        }
        if raw.len() >= MAX_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control request head too large",
            ));
        }
        let read = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control head read timeout"))??;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "EOF inside control request head",
            ));
        }
        raw.extend_from_slice(&chunk[..read]);
    }
}

async fn write_json(stream: &mut UnixStream, status: u16, body: &str) -> io::Result<()> {
    let text = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    let response = format!(
        "HTTP/1.1 {status} {text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixStream;

    async fn control_roundtrip(request: &[u8]) -> (ActivityTracker, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let tracker = ActivityTracker::default();
        let server_tracker = tracker.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, server_tracker, 4096)
                .await
                .unwrap();
        });
        let mut client = UnixStream::connect(&path).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        server.await.unwrap();
        (tracker, response)
    }

    #[tokio::test]
    async fn valid_activity_is_recorded() {
        let body = b"{\"container\":\"workerd-session-object\"}";
        let request = format!(
            "POST /v1/activity HTTP/1.1\r\nHost: control\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut wire = request.into_bytes();
        wire.extend_from_slice(body);
        let (tracker, response) = control_roundtrip(&wire).await;
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
        assert_eq!(tracker.len(), 1);
    }

    #[tokio::test]
    async fn proxy_suffix_and_encoded_aliases_are_rejected() {
        for name in ["workerd-session-object-proxy", "encoded%2Fobject"] {
            let body = format!("{{\"container\":\"{name}\"}}");
            let request = format!(
                "POST /v1/activity HTTP/1.1\r\nHost: control\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let (tracker, response) = control_roundtrip(request.as_bytes()).await;
            assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"));
            assert_eq!(tracker.len(), 0);
        }
    }
}
