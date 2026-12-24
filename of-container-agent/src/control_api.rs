//! Local control API used by the of-host/container shim.
//!
//! This is intentionally not part of the Docker API socket: workerd must not
//! be able to mint activity for itself merely by speaking Docker protocol. The
//! control socket requires an HMAC-signed activity claim. Filesystem
//! permissions are defense in depth only, not the authorization boundary.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::control_auth::{verify_activity_claim, ControlAuthConfig, ControlAuthError};
use crate::lease::now_unix_ms;
use crate::reaper::ActivityTracker;

const MAX_HEAD_BYTES: usize = 16 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_REQUEST_READ_TIME: Duration = Duration::from_secs(10);
const MAX_CONTROL_CONNECTIONS: usize = 32;

pub async fn serve_control(
    listener: UnixListener,
    tracker: ActivityTracker,
    max_body_bytes: usize,
    auth: ControlAuthConfig,
    session_id: String,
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
                            tracing::warn!(
                                max_connections = MAX_CONTROL_CONNECTIONS,
                                "control connection dropped: connection limit reached"
                            );
                            continue;
                        }
                        let tracker = tracker.clone();
                        let auth = auth.clone();
                        let session_id = session_id.clone();
                        tasks.spawn(async move {
                            if let Err(error) =
                                handle_connection(stream, tracker, max_body_bytes, auth, session_id)
                                    .await
                            {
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
    auth: ControlAuthConfig,
    session_id: String,
) -> io::Result<()> {
    let read_deadline = Instant::now() + MAX_REQUEST_READ_TIME;
    let (head, head_len, initial) = read_head(&mut stream, read_deadline).await?;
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
        let read = read_with_timeouts(
            &mut stream,
            &mut chunk,
            read_deadline,
            "control body read timeout",
        )
        .await?;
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

    let signatures = request
        .headers
        .iter()
        .filter(|header| header.name.eq_ignore_ascii_case("x-of-activity-sha256"))
        .map(|header| header.value)
        .collect::<Vec<_>>();
    if signatures.len() != 1 {
        return write_json(
            &mut stream,
            401,
            "{\"error\":\"invalid activity signature\"}",
        )
        .await;
    }
    let claim = match verify_activity_claim(&body, signatures[0], &auth, &session_id, now_unix_ms())
    {
        Ok(claim) => claim,
        Err(ControlAuthError::BadSignatureEncoding | ControlAuthError::BadSignature) => {
            return write_json(
                &mut stream,
                401,
                "{\"error\":\"invalid activity signature\"}",
            )
            .await;
        }
        Err(_) => {
            return write_json(&mut stream, 400, "{\"error\":\"invalid activity claim\"}").await;
        }
    };

    // The signed claim only proves the infrastructure control plane asserted
    // activity for this exact container. Receipt time remains the sole activity
    // timestamp; client time is used only for bounded claim expiry.
    tracker.record(&claim.container);
    write_json(&mut stream, 200, "{\"ok\":true}").await
}

async fn read_with_timeouts(
    stream: &mut UnixStream,
    chunk: &mut [u8],
    deadline: Instant,
    timeout_message: &'static str,
) -> io::Result<usize> {
    let per_read_deadline = std::cmp::min(Instant::now() + IO_TIMEOUT, deadline);
    match tokio::time::timeout_at(per_read_deadline, stream.read(chunk)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, timeout_message)),
    }
}

async fn read_head(
    stream: &mut UnixStream,
    deadline: Instant,
) -> io::Result<(Vec<u8>, usize, Vec<u8>)> {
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
        let read =
            read_with_timeouts(stream, &mut chunk, deadline, "control head read timeout").await?;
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
        401 => "Unauthorized",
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
    use hmac::{Hmac, KeyInit, Mac};
    use of_securefs::{parse_service_secret, SecretPurpose, ServiceSecret};
    use sha2::Sha256;
    use tokio::net::UnixStream;

    const TENANT: &str = "tenant:test";
    const SESSION: &str = "session-test";
    const UNIQUE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const ACTOR: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn secret() -> ServiceSecret {
        parse_service_secret(
            b"0123456789abcdef0123456789abcdef",
            SecretPurpose::ServiceHmac,
        )
        .unwrap()
    }

    fn auth() -> ControlAuthConfig {
        ControlAuthConfig {
            tenant_id: TENANT.into(),
            secret: secret(),
        }
    }

    fn sign(secret: &ServiceSecret, body: &[u8]) -> String {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        hex::encode(mac.finalize().into_bytes())
    }

    fn claim_body(container: &str, expires_ms: u64) -> Vec<u8> {
        format!(
            "{{\"schemaVersion\":1,\"tenantId\":\"{TENANT}\",\"workerId\":\"w-test\",\"className\":\"Counter\",\"uniqueKey\":\"{UNIQUE}\",\"actorId\":\"{ACTOR}\",\"container\":\"{container}\",\"expiresAtUnixMs\":{expires_ms}}}"
        )
        .into_bytes()
    }

    fn request(body: &[u8], signature: Option<String>) -> Vec<u8> {
        let sig = signature
            .map(|sig| format!("X-Of-Activity-Sha256: {sig}\r\n"))
            .unwrap_or_default();
        let mut wire = format!(
            "POST /v1/activity HTTP/1.1\r\nHost: control\r\nContent-Length: {}\r\n{sig}\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(body);
        wire
    }

    async fn control_roundtrip(request: &[u8]) -> (ActivityTracker, Vec<u8>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let tracker = ActivityTracker::default();
        let server_tracker = tracker.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_connection(stream, server_tracker, 4096, auth(), SESSION.to_string())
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
    async fn signed_valid_activity_is_recorded() {
        let container = format!("workerd-{SESSION}-{UNIQUE}-{ACTOR}");
        let body = claim_body(&container, crate::lease::now_unix_ms() + 10_000);
        let sig = sign(&secret(), &body);
        let (tracker, response) = control_roundtrip(&request(&body, Some(sig))).await;
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200"));
        assert_eq!(tracker.len(), 1);
    }

    #[tokio::test]
    async fn missing_or_bad_signature_is_unauthorized() {
        let container = format!("workerd-{SESSION}-{UNIQUE}-{ACTOR}");
        let body = claim_body(&container, crate::lease::now_unix_ms() + 10_000);
        let (tracker, response) = control_roundtrip(&request(&body, None)).await;
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 401"));
        assert_eq!(tracker.len(), 0);

        let (tracker, response) = control_roundtrip(&request(&body, Some("00".repeat(32)))).await;
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 401"));
        assert_eq!(tracker.len(), 0);
    }

    #[tokio::test]
    async fn proxy_suffix_and_encoded_actor_aliases_are_rejected() {
        for actor in ["object-proxy", "encoded%2Fobject"] {
            let unique = UNIQUE;
            let container = format!("workerd-{SESSION}-{unique}-{actor}");
            let body = format!(
                "{{\"schemaVersion\":1,\"tenantId\":\"{TENANT}\",\"workerId\":\"w-test\",\"className\":\"Counter\",\"uniqueKey\":\"{unique}\",\"actorId\":\"{actor}\",\"container\":\"{container}\",\"expiresAtUnixMs\":{}}}",
                crate::lease::now_unix_ms() + 10_000
            )
            .into_bytes();
            let sig = sign(&secret(), &body);
            let (tracker, response) = control_roundtrip(&request(&body, Some(sig))).await;
            assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 400"));
            assert_eq!(tracker.len(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_drip_head_hits_absolute_deadline() {
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let deadline = Instant::now() + Duration::from_millis(100);
        let reader = tokio::spawn(async move { read_head(&mut server, deadline).await });
        let writer = tokio::spawn(async move {
            for _ in 0..8 {
                if client.write_u8(b'x').await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        });

        let joined = tokio::time::timeout(Duration::from_secs(1), reader)
            .await
            .expect("slow-drip read should finish");
        let error = joined
            .expect("read task should join")
            .expect_err("slow-drip read must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        writer.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn slow_drip_body_hits_absolute_request_deadline() {
        let (server, mut client) = UnixStream::pair().unwrap();
        let handler = tokio::spawn(async move {
            handle_connection(
                server,
                ActivityTracker::default(),
                4096,
                auth(),
                SESSION.to_string(),
            )
            .await
        });
        client
            .write_all(b"POST /v1/activity HTTP/1.1\r\nHost: control\r\nContent-Length: 5\r\n\r\n")
            .await
            .unwrap();
        let writer = tokio::spawn(async move {
            for _ in 0..5 {
                if client.write_u8(b'x').await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2_900)).await;
            }
        });

        let joined = tokio::time::timeout(Duration::from_secs(15), handler)
            .await
            .expect("slow-drip request should finish");
        let error = joined
            .expect("handler task should join")
            .expect_err("slow-drip body must hit the absolute deadline");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        writer.await.unwrap();
    }
}
