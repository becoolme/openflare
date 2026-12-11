//! Minimal HTTP/1 request-boundary handling for create policy enforcement.
//!
//! This is not a general HTTP proxy. It reads one request head, fully buffers
//! only `/containers/create` bodies (bounded), and then returns the connection
//! to transparent byte forwarding. Response traffic, upgrades, pipelined
//! trailing bytes, and non-create request bodies are never interpreted.

use std::io;
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::docker_control::DockerControl;
use crate::policy::{
    container_state_counts_toward_quota, create_body_image_digest, enforce_create_policy,
    quota_key_for_container_name, PolicyConfig, PolicyError,
};
use crate::reaper::{valid_activity_base, OwnershipTracker};

const MAX_HEAD_BYTES: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
const CREATE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

pub async fn proxy_with_policy(
    mut client: UnixStream,
    mut upstream: UnixStream,
    policy: &PolicyConfig,
    ownership: &OwnershipTracker,
    control_upstream_path: PathBuf,
    control_connect_timeout: Duration,
) -> io::Result<(u64, u64)> {
    let head = match read_request_head(&mut client).await? {
        Some(head) => head,
        None => return Ok((0, 0)),
    };

    let bridge_probe = head.method == "GET" && head.path == "/networks/bridge";
    let head = if bridge_probe {
        match &policy.tenant_network {
            Some(network) => rewrite_request_target(head, &format!("/networks/{network}"))?,
            None => head,
        }
    } else {
        head
    };

    // workerd needs only its hard-coded bridge inspect probe, which was
    // rewritten above. Network mutation is never tenant business: ownership
    // labels are predictable and therefore cannot be the authority that keeps
    // one tenant from pre-creating or altering another tenant's bridge.
    if network_api_path(&head.path) && !bridge_probe {
        write_simple_error(&mut client, 403, "Docker network management is not allowed").await?;
        return Ok((0, 0));
    }

    // Images are node-local shared state prepared by the supervisor before the
    // tenant socket exists. Tenant-initiated pull/load/build/tag/push/delete or
    // prune would bypass credential authority, cross-tenant availability, and
    // disk accounting, so the entire mutation surface is outside the tenant API.
    if image_mutation_api_path(&head.method, &head.path) {
        write_simple_error(&mut client, 403, "Docker image mutation is not allowed").await?;
        return Ok((0, 0));
    }

    let Some(create_name) = create_name_from_path(&head.path) else {
        if is_upgrade_request(&head) {
            upstream.write_all(&head.raw).await?;
            return copy_bidirectional(&mut client, &mut upstream).await;
        }
        // An application may open one long-lived monitor RPC after a
        // successful start/adoption. Ownership of that exact connection is a
        // truthful lifecycle signal; `/wait?condition=removed` cleanup probes
        // and malformed/alias names are deliberately not ownership.
        if head.method == "POST" {
            if let Some(container_name) = monitor_wait_name(&head.path) {
                if head.raw.len() > head.head_len {
                    write_simple_error(
                        &mut client,
                        400,
                        "pipelined requests on Docker proxy connection are not allowed",
                    )
                    .await?;
                    return Ok((0, 0));
                }
                upstream
                    .write_all(&reframe_request_head_close(&head))
                    .await?;
                return copy_monitor_bidirectional(
                    &mut client,
                    &mut upstream,
                    ownership,
                    &container_name,
                )
                .await;
            }
        }
        return forward_single_non_create_request(&mut client, &mut upstream, &head).await;
    };

    let framed = read_create_body(&mut client, head, policy.max_create_body_bytes).await?;
    if !framed.trailing.is_empty() {
        write_simple_error(
            &mut client,
            400,
            "pipelined requests on create connection are not allowed",
        )
        .await?;
        return Ok((0, 0));
    }
    let rewritten = match enforce_create_policy(&framed.body, create_name.as_deref(), policy) {
        Ok(body) => body,
        Err(error) => {
            tracing::warn!(reason = %error.reason, "container create rejected by policy");
            write_policy_error(&mut client, &error).await?;
            return Ok((0, 0));
        }
    };

    let quota_key = match quota_key_for_create(&framed.body, create_name.as_deref(), policy) {
        Ok(key) => key,
        Err(reason) => {
            tracing::warn!(reason, "container create rejected by quota identity policy");
            write_simple_error(&mut client, 400, &reason).await?;
            return Ok((0, 0));
        }
    };
    let _quota_guard = if let Some(key) = &quota_key {
        let lock = policy.container_quota_locks.lock_for(key);
        let guard = lock.lock_owned().await;
        let session_id = policy
            .container_quota_session_id
            .as_deref()
            .ok_or_else(|| io::Error::other("container quota session missing"))?;
        let quota = policy
            .container_instance_quotas
            .get(key)
            .ok_or_else(|| io::Error::other("container quota missing"))?;
        let mut control = DockerControl::new(control_upstream_path, control_connect_timeout);
        let containers = match control.list_session_containers(session_id).await {
            Ok(containers) => containers,
            Err(error) => {
                tracing::warn!(%error, "container quota admission could not list Docker containers");
                write_simple_error(
                    &mut client,
                    503,
                    "container concurrency quota admission unavailable",
                )
                .await?;
                return Ok((0, 0));
            }
        };
        let active = containers
            .iter()
            .filter(|container| container_state_counts_toward_quota(&container.state))
            .filter(|container| {
                container.primary_name().is_some_and(|name| {
                    quota_key_for_container_name(
                        &name,
                        session_id,
                        &policy.container_instance_quotas,
                    ) == Some(key.as_str())
                })
            })
            .count();
        if active >= quota.max_instances as usize {
            // Do not use Docker's 409 here: workerd interprets create 409 as a
            // same-name conflict, deletes that container, and retries. A quota
            // denial must never trigger the conflict-compensation path.
            tracing::warn!(
                active,
                max_instances = quota.max_instances,
                "container concurrency quota exceeded"
            );
            write_simple_error(
                &mut client,
                429,
                "container concurrency quota exceeded for this application",
            )
            .await?;
            return Ok((0, 0));
        }
        Some(guard)
    } else {
        None
    };

    let wire = reframe_request(&framed.head, &rewritten);
    upstream.write_all(&wire).await?;
    upstream.shutdown().await?;
    let mut response_bytes = 0u64;
    if quota_key.is_some() {
        // Admission must cover acceptance by Docker, not merely the pre-create
        // list. Read the first bounded response head while still holding the
        // per-key mutex; subsequent bytes (including error bodies) are opaque.
        let response_head = read_response_head(&mut upstream).await?;
        client.write_all(&response_head).await?;
        response_bytes += response_head.len() as u64;
    }
    response_bytes += tokio::io::copy(&mut upstream, &mut client).await?;
    let _ = client.shutdown().await;
    Ok((wire.len() as u64, response_bytes))
}

struct RequestHead {
    method: String,
    path: String,
    version: u8,
    headers: Vec<(String, String)>,
    head_len: usize,
    raw: Vec<u8>,
}

/// Copy a monitor wait connection while making ownership follow the client
/// side of the connection, not Docker's willingness to cancel the upstream
/// `/wait` response. `copy_bidirectional` only returns after both directions
/// finish; if workerd dies but Docker keeps the wait open, retaining the guard
/// for the whole copy would suppress the inactivity backstop forever.
async fn copy_monitor_bidirectional(
    client: &mut UnixStream,
    upstream: &mut UnixStream,
    ownership: &OwnershipTracker,
    container_name: &str,
) -> io::Result<(u64, u64)> {
    let (mut client_read, mut client_write) = client.split();
    let (mut upstream_read, mut upstream_write) = upstream.split();
    let client_to_upstream = async {
        let _guard = ownership.acquire(container_name);
        let mut probe = [0u8; 1];
        // `/wait` carries no request body; never forward additional client bytes
        // (which could smuggle a second HTTP/1.1 request) to Docker. Wait only
        // for EOF to release container ownership when workerd disconnects.
        let res = client_read.read(&mut probe).await;
        let shutdown = upstream_write.shutdown().await;
        match res {
            Ok(0) => (Ok(0u64), shutdown),
            Ok(_) => (
                Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected trailing bytes on monitor wait connection",
                )),
                shutdown,
            ),
            Err(err) => (Err(err), shutdown),
        }
    };
    let upstream_to_client = async {
        let copied = tokio::io::copy(&mut upstream_read, &mut client_write).await;
        let shutdown = client_write.shutdown().await;
        (copied, shutdown)
    };
    let ((client_copied, client_shutdown), (upstream_copied, upstream_shutdown)) =
        tokio::join!(client_to_upstream, upstream_to_client);
    let client_copied = client_copied?;
    client_shutdown?;
    let upstream_copied = upstream_copied?;
    upstream_shutdown?;
    Ok((client_copied, upstream_copied))
}

fn quota_key_for_create(
    body: &[u8],
    name: Option<&str>,
    policy: &PolicyConfig,
) -> Result<Option<String>, String> {
    if policy.container_instance_quotas.is_empty() {
        return Ok(None);
    }
    let Some(session_id) = policy.container_quota_session_id.as_deref() else {
        return Ok(None);
    };
    let Some(digest) = create_body_image_digest(body) else {
        return Ok(None);
    };
    if !policy
        .container_instance_quotas
        .values()
        .any(|quota| quota.image_digest == digest)
    {
        return Ok(None);
    }
    let name = name.ok_or_else(|| {
        "quota-governed container image requires an exact workerd container name".to_string()
    })?;
    // The platform sidecar is infrastructure even if a tenant intentionally
    // selects the same image digest as the interceptor image. Only the app
    // container counts against the application concurrency quota.
    if name.ends_with("-proxy") {
        return Ok(None);
    }
    let key = quota_key_for_container_name(name, session_id, &policy.container_instance_quotas)
        .ok_or_else(|| {
            "quota-governed container image has an unrecognized workerd container name".to_string()
        })?;
    let quota = policy
        .container_instance_quotas
        .get(key)
        .ok_or_else(|| "container quota key missing".to_string())?;
    if quota.image_digest != digest {
        return Err("container image digest does not match the quota-governed application".into());
    }
    Ok(Some(key.to_string()))
}

async fn read_response_head(upstream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        if find_head_end(&raw).is_some() {
            break;
        }
        if raw.len() >= MAX_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker response head too large",
            ));
        }
        let read = tokio::time::timeout(CREATE_RESPONSE_TIMEOUT, upstream.read(&mut chunk))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out reading Docker response head",
                )
            })??;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Docker closed before create response head",
            ));
        }
        raw.extend_from_slice(&chunk[..read]);
    }
    let head_len = find_head_end(&raw).expect("checked");
    let mut parsed_headers = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut parsed_headers);
    if !response
        .parse(&raw[..head_len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed Docker response head"))?
        .is_complete()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete Docker response head",
        ));
    }
    Ok(raw)
}

/// Rewrite only the request target in the first HTTP line, preserving the
/// original header bytes and any already-read trailing bytes exactly. This is
/// used for workerd's hard-coded `/networks/bridge` probe; the response shape
/// remains Docker's own network inspect response for the scoped tenant network.
fn rewrite_request_target(mut head: RequestHead, target: &str) -> io::Result<RequestHead> {
    let line_end = find_crlf(&head.raw, 0)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "unterminated request line"))?;
    let line = &head.raw[..line_end];
    let first_space = line
        .iter()
        .position(|byte| *byte == b' ')
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed request line"))?;
    let second_space = line[first_space + 1..]
        .iter()
        .position(|byte| *byte == b' ')
        .map(|pos| first_space + 1 + pos)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed request target"))?;
    let mut raw = Vec::with_capacity(head.raw.len() + target.len());
    raw.extend_from_slice(&head.raw[..first_space + 1]);
    raw.extend_from_slice(target.as_bytes());
    raw.extend_from_slice(&head.raw[second_space..]);
    // `head_len` marks where the header block ends in `raw`; the target
    // replacement changes the request line length, so shift it by the same
    // delta or a longer target would turn header bytes into "body/pipelined"
    // bytes for the single-request forwarder.
    let old_target_len = second_space - first_space - 1;
    head.head_len = head.head_len + target.len() - old_target_len;
    head.path = target.to_string();
    head.raw = raw;
    Ok(head)
}

struct FramedCreateRequest {
    head: RequestHead,
    body: Vec<u8>,
    /// Bytes already read after the body (normally HTTP pipelining). Rejected
    /// fail-closed so no second HTTP request can be smuggled over the socket.
    trailing: Vec<u8>,
}

async fn read_request_head(client: &mut UnixStream) -> io::Result<Option<RequestHead>> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_len = loop {
        if let Some(pos) = find_head_end(&raw) {
            break pos;
        }
        if raw.len() >= MAX_HEAD_BYTES {
            write_simple_error(client, 431, "request head too large").await?;
            return Ok(None);
        }
        let read = tokio::time::timeout(READ_TIMEOUT, client.read(&mut chunk))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "timed out reading request head")
            })??;
        if read == 0 {
            return Ok(None);
        }
        raw.extend_from_slice(&chunk[..read]);
    };

    let mut parsed_headers = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut parsed_headers);
    let parsed = request
        .parse(&raw[..head_len])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP request head"))?;
    if !parsed.is_complete() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "incomplete HTTP request head",
        ));
    }
    let version = request.version.ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "missing HTTP request version")
    })?;
    let method = request
        .method
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP method"))?
        .to_string();
    let path = request
        .path
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP path"))?
        .to_string();
    let headers = request
        .headers
        .iter()
        .map(|header| {
            (
                header.name.to_string(),
                String::from_utf8_lossy(header.value).into_owned(),
            )
        })
        .collect();
    Ok(Some(RequestHead {
        method,
        path,
        version,
        headers,
        head_len,
        raw,
    }))
}

async fn read_create_body(
    client: &mut UnixStream,
    head: RequestHead,
    max_body: usize,
) -> io::Result<FramedCreateRequest> {
    if head.method != "POST" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "container create must use POST",
        ));
    }
    let transfer_encodings = header_values(&head.headers, "transfer-encoding");
    let content_lengths = header_values(&head.headers, "content-length");
    if !transfer_encodings.is_empty() && !content_lengths.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "conflicting transfer-encoding and content-length",
        ));
    }
    if transfer_encodings.len() > 1 || content_lengths.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "duplicate body framing headers",
        ));
    }

    let rest = head.raw[head.head_len..].to_vec();
    if let Some(transfer_encoding) = transfer_encodings.first() {
        if !transfer_encoding.trim().eq_ignore_ascii_case("chunked") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported transfer encoding",
            ));
        }
        read_chunked_body(client, head, rest, max_body).await
    } else {
        let content_length = match content_lengths.first() {
            Some(value) => value.trim().parse::<usize>().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid content-length")
            })?,
            None => 0,
        };
        if content_length > max_body {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "container create body exceeds policy inspection limit",
            ));
        }
        read_fixed_body(client, head, rest, content_length).await
    }
}

async fn read_fixed_body(
    client: &mut UnixStream,
    head: RequestHead,
    mut rest: Vec<u8>,
    content_length: usize,
) -> io::Result<FramedCreateRequest> {
    while rest.len() < content_length {
        let mut chunk = [0u8; 8192];
        let read = tokio::time::timeout(READ_TIMEOUT, client.read(&mut chunk))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "timed out reading request body")
            })??;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client EOF inside request body",
            ));
        }
        rest.extend_from_slice(&chunk[..read]);
    }
    let body = rest[..content_length].to_vec();
    let trailing = rest[content_length..].to_vec();
    Ok(FramedCreateRequest {
        head,
        body,
        trailing,
    })
}

async fn read_chunked_body(
    client: &mut UnixStream,
    head: RequestHead,
    mut rest: Vec<u8>,
    max_body: usize,
) -> io::Result<FramedCreateRequest> {
    let encoded_limit = max_body.saturating_mul(2).saturating_add(64 * 1024);
    loop {
        match decode_chunked(&rest, max_body) {
            Ok(Some((body, consumed))) => {
                let trailing = rest[consumed..].to_vec();
                return Ok(FramedCreateRequest {
                    head,
                    body,
                    trailing,
                });
            }
            Ok(None) => {}
            Err(error) => return Err(error),
        }
        if rest.len() > encoded_limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunked create body exceeds policy inspection limit",
            ));
        }
        let mut chunk = [0u8; 8192];
        let read = tokio::time::timeout(READ_TIMEOUT, client.read(&mut chunk))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "timed out reading chunked body")
            })??;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "client EOF inside chunked body",
            ));
        }
        rest.extend_from_slice(&chunk[..read]);
    }
}

fn decode_chunked(input: &[u8], max_body: usize) -> io::Result<Option<(Vec<u8>, usize)>> {
    let mut pos = 0usize;
    let mut body = Vec::new();
    loop {
        let Some(line_end) = find_crlf(input, pos) else {
            return Ok(None);
        };
        let line = &input[pos..line_end];
        let size_text = line.split(|byte| *byte == b';').next().unwrap_or_default();
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        let size = usize::from_str_radix(size_text.trim(), 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        pos = line_end + 2;
        if size == 0 {
            loop {
                let Some(trailer_end) = find_crlf(input, pos) else {
                    return Ok(None);
                };
                if trailer_end == pos {
                    return Ok(Some((body, pos + 2)));
                }
                pos = trailer_end + 2;
            }
        }
        if body.len().saturating_add(size) > max_body {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "container create body exceeds policy inspection limit",
            ));
        }
        if input.len() < pos + size + 2 {
            return Ok(None);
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

fn is_upgrade_request(head: &RequestHead) -> bool {
    head.headers
        .iter()
        .any(|(name, value)| name.eq_ignore_ascii_case("upgrade") && !value.trim().is_empty())
}

fn reframe_request_head_close(head: &RequestHead) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.{}\r\n", head.method, head.path, head.version).into_bytes();
    for (name, value) in &head.headers {
        if name.eq_ignore_ascii_case("connection") {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out
}

async fn forward_single_non_create_request(
    client: &mut UnixStream,
    upstream: &mut UnixStream,
    head: &RequestHead,
) -> io::Result<(u64, u64)> {
    let chunked = head.headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
    });
    let content_length = head
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.trim().parse::<usize>().ok());

    let buffered = &head.raw[head.head_len..];
    let rewritten_head = reframe_request_head_close(head);

    if chunked {
        // Only one HTTP request is allowed per connection; reject pipelined
        // bytes after the terminating zero-length chunk is forwarded.
        upstream.write_all(&rewritten_head).await?;
        let mut sent = rewritten_head.len() as u64;
        if !buffered.is_empty() {
            upstream.write_all(buffered).await?;
            sent += buffered.len() as u64;
        }
        // Half-close once the client closes its write side; Connection: close
        // instructs Docker to close after this single response.
        let (mut c_rd, mut c_wr) = client.split();
        let (mut u_rd, mut u_wr) = upstream.split();
        let c2u = async {
            let n = tokio::io::copy(&mut c_rd, &mut u_wr).await;
            let _ = u_wr.shutdown().await;
            n
        };
        let u2c = async {
            let n = tokio::io::copy(&mut u_rd, &mut c_wr).await;
            let _ = c_wr.shutdown().await;
            n
        };
        let (c_res, u_res) = tokio::join!(c2u, u2c);
        return Ok((sent + c_res.unwrap_or(0), u_res?));
    }

    let expected_body = content_length.unwrap_or(0);
    if buffered.len() > expected_body {
        write_simple_error(
            client,
            400,
            "pipelined requests on Docker proxy connection are not allowed",
        )
        .await?;
        return Ok((0, 0));
    }

    upstream.write_all(&rewritten_head).await?;
    let mut sent = rewritten_head.len() as u64;
    if !buffered.is_empty() {
        upstream.write_all(buffered).await?;
        sent += buffered.len() as u64;
    }
    let remaining = expected_body - buffered.len();
    if remaining > 0 {
        let mut limited = client.take(remaining as u64);
        let copied = tokio::io::copy(&mut limited, upstream).await?;
        sent += copied;
        if copied < remaining as u64 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated request body on Docker proxy connection",
            ));
        }
    }
    // Half-close write side to Docker so no second HTTP/1.1 keep-alive request
    // can ever reach the Docker daemon on this connection.
    upstream.shutdown().await?;
    let received = tokio::io::copy(upstream, client).await?;
    let _ = client.shutdown().await;
    Ok((sent, received))
}

fn reframe_request(head: &RequestHead, body: &[u8]) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.{}\r\n", head.method, head.path, head.version).into_bytes();
    for (name, value) in &head.headers {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

fn create_name_from_path(path: &str) -> Option<Option<String>> {
    let (_path_only, query) = path.split_once('?').unwrap_or((path, ""));
    let segments = versionless_api_decoded_segments(path);
    let is_create = segments.len() == 2 && segments[0] == "containers" && segments[1] == "create";
    if !is_create {
        return None;
    }
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == "name" {
            return Some(Some(percent_decode_once(value)));
        }
    }
    Some(None)
}

fn versionless_api_segments(path: &str) -> Vec<&str> {
    let path_only = path.split_once('?').map_or(path, |(path, _)| path);
    let mut segments: Vec<&str> = path_only
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if segments.first().is_some_and(|first| {
        first.starts_with('v')
            && first.len() > 1
            && first[1..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
    }) {
        segments.remove(0);
    }
    segments
}

fn versionless_api_decoded_segments(path: &str) -> Vec<String> {
    let path_only = path.split_once('?').map_or(path, |(path, _)| path);
    let mut segments: Vec<String> = path_only
        .split('/')
        .filter(|part| !part.is_empty())
        .map(percent_decode_once)
        .collect();
    if segments.first().is_some_and(|first| {
        first.starts_with('v')
            && first.len() > 1
            && first[1..]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.')
    }) {
        segments.remove(0);
    }
    segments
}

fn network_api_path(path: &str) -> bool {
    versionless_api_decoded_segments(path)
        .first()
        .is_some_and(|first| first == "networks")
}

fn image_mutation_api_path(method: &str, path: &str) -> bool {
    let segments = versionless_api_decoded_segments(path);
    let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
    match method {
        "POST" => {
            segments == ["images", "create"]
                || segments == ["images", "load"]
                || segments == ["images", "prune"]
                || segments == ["build"]
                || segments == ["commit"]
                || (segments.len() == 3
                    && segments[0] == "images"
                    && matches!(segments[2], "push" | "tag"))
        }
        "DELETE" => segments.len() >= 2 && segments[0] == "images",
        _ => false,
    }
}

fn monitor_wait_name(path: &str) -> Option<String> {
    let (path_only, query) = path.split_once('?').unwrap_or((path, ""));
    // Cleanup uses `/wait?condition=removed` and is control-plane deletion
    // evidence, not ownership. Only the exact bare monitor wait qualifies.
    if !query.is_empty() {
        return None;
    }
    let segments = versionless_api_segments(path_only);
    if segments.len() != 3 || segments[0] != "containers" || segments[2] != "wait" {
        return None;
    }
    let decoded = percent_decode_once(segments[1]);
    // Ownership must be the exact workerd canonical object identity. Even when
    // percent-decoding happens to produce a valid name (`%61pp` -> `app`), the
    // encoded spelling is an alias workerd does not use for these canonical
    // characters and must not create a second ownership authority.
    if decoded != segments[1] {
        return None;
    }
    valid_activity_base(&decoded).then_some(decoded)
}

fn percent_decode_once(input: &str) -> String {
    let input = input.as_bytes();
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            let hi = hex_value(input[i + 1]);
            let lo = hex_value(input[i + 2]);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn find_head_end(input: &[u8]) -> Option<usize> {
    input
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn find_crlf(input: &[u8], start: usize) -> Option<usize> {
    if start >= input.len() {
        return None;
    }
    input[start..]
        .windows(2)
        .position(|window| window == b"\r\n")
        .map(|pos| start + pos)
}

async fn write_policy_error(client: &mut UnixStream, error: &PolicyError) -> io::Result<()> {
    if error.invalid_config {
        write_simple_error(client, 500, "agent policy is invalid").await
    } else {
        write_simple_error(client, 403, &error.reason).await
    }
}

async fn write_simple_error(client: &mut UnixStream, status: u16, reason: &str) -> io::Result<()> {
    let status_text = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        413 => "Payload Too Large",
        409 => "Conflict",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let escaped = reason.replace('\\', "\\\\").replace('"', "\\\"");
    let body = format!("{{\"message\":\"of-container-agent: {escaped}\"}}");
    let response = format!(
        "HTTP/1.1 {status} {status_text}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    client.write_all(response.as_bytes()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reaper::OwnershipTracker;
    use std::collections::BTreeSet;

    fn policy() -> PolicyConfig {
        PolicyConfig::new(
            "runsc".to_string(),
            BTreeSet::from(["sha256:".to_string() + &"a".repeat(64)]),
            1_000_000_000,
            256 * 1024 * 1024,
        )
    }

    #[test]
    fn network_api_path_recognizes_versioned_network_endpoints() {
        assert!(network_api_path("/networks/create"));
        assert!(network_api_path("/%6eetworks/create"));
        assert!(network_api_path("/v%31.43/networks/create"));
        assert!(network_api_path("/v1.43/networks/br-0123456789ab/connect"));
        assert!(network_api_path("/networks/bridge"));
        assert!(!network_api_path("/containers/create"));
        assert!(!network_api_path("/volumes/create"));
    }

    #[test]
    fn image_mutation_path_recognizes_shared_image_store_writes() {
        for (method, path) in [
            ("POST", "/images/create?fromImage=registry.example/app"),
            ("POST", "/%69mages/create?fromImage=registry.example/app"),
            (
                "POST",
                "/v%31.43/images/create?fromImage=registry.example/app",
            ),
            ("POST", "/v1.43/images/load"),
            ("POST", "/images/prune"),
            ("POST", "/v1.43/build?t=x"),
            ("POST", "/commit?container=app"),
            ("POST", "/images/registry.example%2Fapp/push"),
            ("POST", "/v1.43/images/registry.example%2Fapp/tag"),
            ("DELETE", "/images/registry.example%2Fapp"),
            ("DELETE", "/v1.43/images/sha256:abc?force=true"),
        ] {
            assert!(image_mutation_api_path(method, path), "{method} {path}");
        }
        for (method, path) in [
            ("GET", "/images/json"),
            ("GET", "/v1.43/images/registry.example%2Fapp/json"),
            ("POST", "/containers/create"),
            ("DELETE", "/containers/app"),
        ] {
            assert!(!image_mutation_api_path(method, path), "{method} {path}");
        }
    }

    #[test]
    fn monitor_wait_name_accepts_only_exact_app_monitor_paths() {
        assert_eq!(
            monitor_wait_name("/containers/workerd-session-class-abc/wait"),
            Some("workerd-session-class-abc".to_string())
        );
        assert_eq!(
            monitor_wait_name("/v1.43/containers/workerd-session-class-abc/wait"),
            Some("workerd-session-class-abc".to_string())
        );
        assert_eq!(
            monitor_wait_name("/containers/app/wait?condition=removed"),
            None
        );
        assert_eq!(monitor_wait_name("/containers/app-proxy/wait"), None);
        assert_eq!(monitor_wait_name("/containers/bad%2Fname/wait"), None);
        assert_eq!(monitor_wait_name("/containers/%61pp/wait"), None);
        assert_eq!(monitor_wait_name("/containers/app"), None);
    }

    #[test]
    fn bridge_network_target_rewrite_preserves_bytes_after_target() {
        let raw = b"GET /networks/bridge HTTP/1.1\r\nHost: docker\r\nX-Test: keep\r\n\r\ntrailing";
        let head = RequestHead {
            method: "GET".to_string(),
            path: "/networks/bridge".to_string(),
            version: 1,
            headers: vec![
                ("Host".to_string(), "docker".to_string()),
                ("X-Test".to_string(), "keep".to_string()),
            ],
            head_len: raw.len() - 8,
            raw: raw.to_vec(),
        };
        let network = format!("of-{}", "a".repeat(64));
        let rewritten = rewrite_request_target(head, &format!("/networks/{network}")).unwrap();
        // The header block still ends exactly before the trailing bytes, so a
        // probe with no body is not mistaken for a pipelined request.
        assert_eq!(rewritten.raw.len() - rewritten.head_len, 8);
        assert!(rewritten.raw[..rewritten.head_len].ends_with(b"\r\n\r\n"));
        let text = String::from_utf8(rewritten.raw).unwrap();
        assert!(text.starts_with(&format!("GET /networks/{network} HTTP/1.1\r\n")));
        assert!(text.contains("X-Test: keep"));
        assert!(text.ends_with("trailing"));
    }

    #[tokio::test]
    async fn rewritten_bridge_probe_forwards_as_single_request() {
        let raw = b"GET /networks/bridge HTTP/1.1\r\nHost: docker\r\n\r\n";
        let head = RequestHead {
            method: "GET".to_string(),
            path: "/networks/bridge".to_string(),
            version: 1,
            headers: vec![("Host".to_string(), "docker".to_string())],
            head_len: raw.len(),
            raw: raw.to_vec(),
        };
        let network = format!("of-{}", "b".repeat(64));
        let head = rewrite_request_target(head, &format!("/networks/{network}")).unwrap();
        let (mut client, mut client_peer) = UnixStream::pair().unwrap();
        let (mut upstream, mut upstream_peer) = UnixStream::pair().unwrap();
        let docker = tokio::spawn(async move {
            let mut seen = Vec::new();
            upstream_peer.read_to_end(&mut seen).await.unwrap();
            let _ = upstream_peer
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
            let _ = upstream_peer.shutdown().await;
            seen
        });
        let workerd = tokio::spawn(async move {
            let mut response = Vec::new();
            client_peer.read_to_end(&mut response).await.unwrap();
            response
        });
        forward_single_non_create_request(&mut client, &mut upstream, &head)
            .await
            .unwrap();
        // Release both proxy ends so a rejected probe cannot hang the fakes.
        drop(client);
        drop(upstream);
        let seen = String::from_utf8(docker.await.unwrap()).unwrap();
        assert!(seen.starts_with(&format!("GET /networks/{network} HTTP/1.1\r\n")));
        let response = String::from_utf8(workerd.await.unwrap()).unwrap();
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(!response.contains("pipelined"), "{response}");
    }

    async fn fake_control_list(
        dir: &tempfile::TempDir,
        body: String,
    ) -> (PathBuf, tokio::task::JoinHandle<()>) {
        let path = dir.path().join("control.sock");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                head.extend_from_slice(&chunk[..read]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        (path, task)
    }

    fn quota_test_shape() -> (String, String, String, String) {
        (
            "of-session".to_string(),
            "a".repeat(64),
            "b".repeat(64),
            format!("sha256:{}", "c".repeat(64)),
        )
    }

    fn quota_policy(session: &str, key: &str, digest: &str, max_instances: u32) -> PolicyConfig {
        PolicyConfig::new(
            "runsc".to_string(),
            BTreeSet::from([digest.to_string()]),
            1_000_000_000,
            256 * 1024 * 1024,
        )
        .with_container_instance_quotas(
            std::collections::BTreeMap::from([(
                key.to_string(),
                crate::ContainerInstanceQuota {
                    max_instances,
                    image_digest: digest.to_string(),
                },
            )]),
            session.to_string(),
        )
    }

    fn governed_create_request(session: &str, key: &str, actor: &str, digest: &str) -> Vec<u8> {
        let name = format!("workerd-{session}-{key}-{actor}");
        let body = format!(
            "{{\"Image\":\"registry.example/app@{digest}\",\"HostConfig\":{{\"NetworkMode\":\"container:{name}-proxy\",\"NanoCpus\":0,\"Memory\":0}}}}"
        );
        format!(
            "POST /containers/create?name={name} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    #[test]
    fn governed_create_shape_passes_policy_and_maps_quota_identity() {
        let (session, key, actor, digest) = quota_test_shape();
        let policy = quota_policy(&session, &key, &digest, 1);
        let request = governed_create_request(&session, &key, &actor, &digest);
        let text = String::from_utf8(request).unwrap();
        let body = text.split("\r\n\r\n").nth(1).unwrap().as_bytes();
        let name = format!("workerd-{session}-{key}-{actor}");
        enforce_create_policy(body, Some(&name), &policy).unwrap();
        assert_eq!(
            quota_key_for_create(body, Some(&name), &policy).unwrap(),
            Some(key)
        );
    }

    #[tokio::test]
    async fn quota_exhaustion_rejects_create_before_reaching_upstream() {
        let ownership = OwnershipTracker::default();
        let dir = tempfile::tempdir().unwrap();
        let (session, key, actor, digest) = quota_test_shape();
        let app_name = format!("workerd-{session}-{key}-{actor}");
        let list = serde_json::json!([{
            "Id":"existing",
            "Names":[format!("/{app_name}")],
            "State":"running",
            "Labels":{"dev.workerd.session":session}
        }])
        .to_string();
        let (control_path, control_task) = fake_control_list(&dir, list).await;
        let policy = quota_policy(&session, &key, &digest, 1);
        let (agent_client, mut client) = UnixStream::pair().unwrap();
        let (agent_upstream, mut upstream) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move {
            proxy_with_policy(
                agent_client,
                agent_upstream,
                &policy,
                &ownership,
                control_path,
                Duration::from_secs(1),
            )
            .await
        });
        client
            .write_all(&governed_create_request(&session, &key, &actor, &digest))
            .await
            .unwrap();
        let mut response = Vec::new();
        while client.read_buf(&mut response).await.unwrap() > 0 {}
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 429"));
        assert!(response.contains("concurrency quota exceeded"));
        let mut byte = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(30), upstream.read(&mut byte)).await {
            Err(_) => {}
            Ok(Ok(0)) => {}
            Ok(Ok(read)) => panic!("quota-exhausted create forwarded {read} byte(s) upstream"),
            Ok(Err(error)) => panic!("upstream probe failed: {error}"),
        }
        control_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn quota_admission_forwards_create_and_releases_after_response_head() {
        let ownership = OwnershipTracker::default();
        let dir = tempfile::tempdir().unwrap();
        let (session, key, actor, digest) = quota_test_shape();
        let (control_path, control_task) = fake_control_list(&dir, "[]".to_string()).await;
        let policy = quota_policy(&session, &key, &digest, 1);
        let (agent_client, mut client) = UnixStream::pair().unwrap();
        let (agent_upstream, mut upstream) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move {
            proxy_with_policy(
                agent_client,
                agent_upstream,
                &policy,
                &ownership,
                control_path,
                Duration::from_secs(1),
            )
            .await
        });
        client
            .write_all(&governed_create_request(&session, &key, &actor, &digest))
            .await
            .unwrap();
        client.shutdown().await.unwrap();
        // Drain the reframed request bytes the proxy forwarded before
        // responding. This path has no EOF propagation — the bidirectional
        // copy that would forward the client's half-close only starts after
        // the response head — so the drain boundary is a short idle timeout
        // rather than EOF. Dropping the upstream socket with unread request
        // bytes in its receive queue makes Linux deliver ECONNRESET instead
        // of an orderly EOF to the proxy, failing this test on Linux CI
        // (macOS discards quietly, which is why it passes locally).
        let mut drained = 0usize;
        loop {
            let mut byte = [0u8; 1];
            // The first byte is guaranteed to arrive once admission accepts
            // the create, so it gets a generous bound; subsequent bytes
            // arrive in the same flush, so a short idle timeout is the drain
            // boundary.
            let bound = if drained == 0 {
                Duration::from_secs(5)
            } else {
                Duration::from_millis(250)
            };
            match tokio::time::timeout(bound, upstream.read(&mut byte)).await {
                Ok(Ok(n)) if n > 0 => drained += n,
                Ok(Ok(_)) => break,
                Ok(Err(error)) => panic!("drain read failed: {error}"),
                Err(_) if drained > 0 => break,
                Err(_) => panic!("proxy never forwarded the admitted create upstream"),
            }
        }
        upstream
            .write_all(b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
            .await
            .unwrap();
        drop(upstream);
        let mut response = Vec::new();
        while client.read_buf(&mut response).await.unwrap() > 0 {}
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 201 Created\r\n"));
        assert!(response.ends_with("{}"));
        control_task.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn image_mutation_is_rejected_before_reaching_upstream() {
        let ownership = OwnershipTracker::default();
        let (agent_client, mut client) = UnixStream::pair().unwrap();
        let (agent_upstream, mut upstream) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move {
            proxy_with_policy(
                agent_client,
                agent_upstream,
                &policy(),
                &ownership,
                PathBuf::from("/nonexistent-docker.sock"),
                Duration::from_millis(10),
            )
            .await
        });
        client
            .write_all(
                b"POST /v1.43/images/create?fromImage=registry.example/private HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        while client.read_buf(&mut response).await.unwrap() > 0 {}
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(response.contains("Docker image mutation is not allowed"));
        let mut byte = [0u8; 1];
        match tokio::time::timeout(Duration::from_millis(30), upstream.read(&mut byte)).await {
            Err(_) => {}
            Ok(Ok(0)) => {}
            Ok(Ok(read)) => panic!("image mutation forwarded {read} byte(s) upstream"),
            Ok(Err(error)) => panic!("upstream probe failed: {error}"),
        }
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn network_mutation_is_rejected_before_reaching_upstream() {
        let ownership = OwnershipTracker::default();
        let (agent_client, mut client) = UnixStream::pair().unwrap();
        let (agent_upstream, _upstream) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move {
            proxy_with_policy(
                agent_client,
                agent_upstream,
                &policy(),
                &ownership,
                PathBuf::from("/nonexistent-docker.sock"),
                Duration::from_millis(10),
            )
            .await
        });
        client
            .write_all(
                b"POST /networks/create HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n{}",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        while client.read_buf(&mut response).await.unwrap() > 0 {}
        let response = String::from_utf8(response).unwrap();
        assert!(response.starts_with("HTTP/1.1 403 Forbidden\r\n"));
        assert!(response.contains("Docker network management is not allowed"));
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn monitor_connection_is_owned_only_while_proxied_connection_is_live() {
        let ownership = OwnershipTracker::default();
        let (agent_client, mut client) = UnixStream::pair().unwrap();
        let (agent_upstream, mut upstream) = UnixStream::pair().unwrap();
        let task = tokio::spawn({
            let ownership = ownership.clone();
            async move {
                proxy_with_policy(
                    agent_client,
                    agent_upstream,
                    &policy(),
                    &ownership,
                    PathBuf::from("/nonexistent-docker.sock"),
                    Duration::from_millis(10),
                )
                .await
            }
        });
        client
            .write_all(
                b"POST /containers/app/wait HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(upstream.read_buf(&mut head).await.unwrap() > 0);
        }
        for _ in 0..100 {
            if ownership.is_owned("app") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(ownership.is_owned("app"));

        client.shutdown().await.unwrap();
        drop(upstream);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!ownership.is_owned("app"));
    }

    #[tokio::test]
    async fn monitor_ownership_drops_on_client_eof_even_if_upstream_wait_stays_open() {
        let ownership = OwnershipTracker::default();
        let (agent_client, mut client) = UnixStream::pair().unwrap();
        let (agent_upstream, mut upstream) = UnixStream::pair().unwrap();
        let task = tokio::spawn({
            let ownership = ownership.clone();
            async move {
                proxy_with_policy(
                    agent_client,
                    agent_upstream,
                    &policy(),
                    &ownership,
                    PathBuf::from("/nonexistent-docker.sock"),
                    Duration::from_millis(10),
                )
                .await
            }
        });
        client
            .write_all(
                b"POST /containers/app/wait HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(upstream.read_buf(&mut head).await.unwrap() > 0);
        }
        for _ in 0..100 {
            if ownership.is_owned("app") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(ownership.is_owned("app"));

        client.shutdown().await.unwrap();
        for _ in 0..100 {
            if !ownership.is_owned("app") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            !ownership.is_owned("app"),
            "ownership must follow client EOF even while upstream Docker wait remains open"
        );

        drop(upstream);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
