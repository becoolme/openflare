//! HTTP/1 request-boundary enforcement for the tenant Docker socket.
//!
//! This is not a general HTTP proxy. A client connection may carry several
//! keep-alive or pipelined requests (workerd's container client reuses one
//! socket and pipelines). Each request is parsed and policy-checked on its
//! own, then forwarded on a fresh upstream Docker connection with
//! `Connection: close`, carrying exactly the request head and its framed body
//! and nothing else. Bytes the client sent after a request are the start of
//! the next request and go through the same checks; they never reach Docker
//! unparsed. Only `/containers/create` bodies are buffered (bounded) and
//! rewritten; other bodies and responses are relayed by their HTTP framing.
//! After a successful upgrade (101) the connection becomes a raw byte stream.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::OwnedMutexGuard;

use crate::docker_control::DockerControl;
use crate::policy::{
    container_state_counts_toward_quota, create_body_image_digest, enforce_create_policy,
    quota_key_for_container_name, PolicyConfig, PolicyError,
};
use crate::reaper::{valid_activity_base, valid_object_name, OwnershipGuard, OwnershipTracker};

const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_CHUNK_LINE_BYTES: usize = 4 * 1024;
/// Bound on client bytes buffered (pipelined requests) while a response is
/// relayed. Past it the connection closes after the response; further bytes
/// are read and discarded only so a disconnect is still observed promptly.
const PIPELINE_BUFFER_LIMIT: usize = 1024 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an idle keep-alive client connection may wait for its next request.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const CREATE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(15);

/// Serve every request on one client connection, one at a time.
///
/// `upstream` is an already connected Docker socket used for the first
/// forwarded request; every later request gets a fresh connection to
/// `upstream_path`. Returns `(client_to_upstream, upstream_to_client)` bytes.
pub async fn proxy_with_policy(
    client: UnixStream,
    upstream: UnixStream,
    policy: &PolicyConfig,
    ownership: &OwnershipTracker,
    upstream_path: PathBuf,
    connect_timeout: Duration,
) -> io::Result<(u64, u64)> {
    let mut client = Client {
        stream: client,
        buf: Vec::new(),
        eof: false,
    };
    let mut upstream = Upstream {
        preconnected: Some(upstream),
        path: upstream_path,
        connect_timeout,
    };
    let mut totals = (0u64, 0u64);
    let mut first = true;
    loop {
        let Some(head) = read_request_head(&mut client, first).await? else {
            break;
        };
        first = false;
        let served = serve_request(&mut client, head, policy, ownership, &mut upstream).await?;
        totals.0 += served.sent;
        totals.1 += served.received;
        if !served.keep_alive {
            break;
        }
    }
    let _ = client.stream.shutdown().await;
    Ok(totals)
}

struct Client {
    stream: UnixStream,
    /// Bytes read from the client but not consumed yet: the rest of the
    /// current request or the start of the next pipelined one.
    buf: Vec<u8>,
    eof: bool,
}

impl Client {
    async fn fill(&mut self, timeout: Option<Duration>, what: &'static str) -> io::Result<usize> {
        let read = fill_buf(&mut self.stream, &mut self.buf, timeout, what).await?;
        if read == 0 {
            self.eof = true;
        }
        Ok(read)
    }
}

struct Upstream {
    preconnected: Option<UnixStream>,
    path: PathBuf,
    connect_timeout: Duration,
}

impl Upstream {
    async fn connect(&mut self) -> io::Result<UnixStream> {
        if let Some(stream) = self.preconnected.take() {
            return Ok(stream);
        }
        connect_upstream(&self.path, self.connect_timeout).await
    }
}

async fn connect_upstream(path: &Path, timeout: Duration) -> io::Result<UnixStream> {
    match tokio::time::timeout(timeout, UnixStream::connect(path)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out connecting to upstream Docker socket",
        )),
    }
}

struct Served {
    sent: u64,
    received: u64,
    keep_alive: bool,
}

impl Served {
    fn closed() -> Self {
        Self {
            sent: 0,
            received: 0,
            keep_alive: false,
        }
    }
}

struct RequestHead {
    method: String,
    path: String,
    version: u8,
    headers: Vec<(String, String)>,
    /// Exactly the request head bytes (request line through the blank line).
    raw: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BodyFraming {
    Length(u64),
    Chunked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResponseFraming {
    Length(u64),
    Chunked,
    CloseDelimited,
}

async fn serve_request(
    client: &mut Client,
    head: RequestHead,
    policy: &PolicyConfig,
    ownership: &OwnershipTracker,
    upstream: &mut Upstream,
) -> io::Result<Served> {
    // The request target is validated before anything routes on it. Docker's
    // router decodes the path once; restricting the target to plain
    // origin-form with no escaped separators, dot segments or empty segments
    // makes the decoded segments below the exact route Docker will dispatch.
    if let Err(reason) = validate_request_target(&head.path) {
        write_simple_error(&mut client.stream, 400, reason).await?;
        return Ok(Served::closed());
    }

    // Only the Docker calls workerd's container client actually makes are
    // forwarded; everything else is refused without contacting Docker.
    let route = match allowed_route(&head.method, &head.path, policy) {
        Ok(route) => route,
        Err(reason) => {
            write_simple_error(&mut client.stream, 403, reason).await?;
            return Ok(Served::closed());
        }
    };

    // workerd's hard-coded default-bridge probe is answered from the
    // agent-owned tenant network so the sidecar joins that network instead.
    let head = match (&route, &policy.tenant_network) {
        (Route::BridgeProbe, Some(network)) => {
            let target = bridge_probe_target(&head.path, network);
            rewrite_request_target(head, &target)?
        }
        _ => head,
    };

    let framing = match request_body_framing(&head) {
        Ok(framing) => framing,
        Err(reason) => {
            write_simple_error(&mut client.stream, 400, reason).await?;
            return Ok(Served::closed());
        }
    };

    if let Route::Create(create_name) = route {
        return serve_create(client, head, framing, Some(create_name), policy, upstream).await;
    }

    if is_upgrade_request(&head) {
        return serve_upgrade(client, head, framing, upstream).await;
    }

    // An application may open one long-lived monitor RPC after a successful
    // start/adoption. Ownership of that exact request is a truthful lifecycle
    // signal while the client stays connected; `/wait?condition=removed`
    // cleanup probes and malformed/alias names are deliberately not ownership.
    let monitor_guard = if head.method == "POST" {
        monitor_wait_name(&head.path).map(|name| ownership.acquire(&name))
    } else {
        None
    };

    let mut upstream = upstream.connect().await?;
    let wire_head = reframe_request_head_close(&head);
    upstream.write_all(&wire_head).await?;
    let mut sent = wire_head.len() as u64;
    sent += forward_body(client, &mut upstream, framing).await?;
    let relayed = relay_response(client, upstream, &head, None, None, monitor_guard).await?;
    Ok(Served {
        sent,
        received: relayed.bytes,
        keep_alive: relayed.keep_alive,
    })
}

async fn serve_create(
    client: &mut Client,
    head: RequestHead,
    framing: BodyFraming,
    create_name: Option<String>,
    policy: &PolicyConfig,
    upstream: &mut Upstream,
) -> io::Result<Served> {
    let body = read_create_body(client, &head, framing, policy.max_create_body_bytes).await?;
    let rewritten = match enforce_create_policy(&body, create_name.as_deref(), policy) {
        Ok(body) => body,
        Err(error) => {
            tracing::warn!(reason = %error.reason, "container create rejected by policy");
            write_policy_error(&mut client.stream, &error).await?;
            return Ok(Served::closed());
        }
    };

    // Derive the quota identity from the body the policy has already validated
    // and rewritten, never from the raw request bytes.
    let quota_key = match quota_key_for_create(&rewritten, create_name.as_deref(), policy) {
        Ok(key) => key,
        Err(reason) => {
            tracing::warn!(reason, "container create rejected by quota identity policy");
            write_simple_error(&mut client.stream, 400, &reason).await?;
            return Ok(Served::closed());
        }
    };
    let quota_guard: Option<OwnedMutexGuard<()>> = if let Some(key) = &quota_key {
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
        let mut control = DockerControl::new(upstream.path.clone(), upstream.connect_timeout);
        let containers = match control.list_session_containers(session_id).await {
            Ok(containers) => containers,
            Err(error) => {
                tracing::warn!(%error, "container quota admission could not list Docker containers");
                write_simple_error(
                    &mut client.stream,
                    503,
                    "container concurrency quota admission unavailable",
                )
                .await?;
                return Ok(Served::closed());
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
                &mut client.stream,
                429,
                "container concurrency quota exceeded for this application",
            )
            .await?;
            return Ok(Served::closed());
        }
        Some(guard)
    } else {
        None
    };

    let mut upstream = upstream.connect().await?;
    let wire = reframe_request(&head, &rewritten);
    upstream.write_all(&wire).await?;
    // Admission must cover acceptance by Docker, not merely the pre-create
    // list: the per-key mutex is held until Docker's response head arrives.
    let head_timeout = quota_guard.as_ref().map(|_| CREATE_RESPONSE_TIMEOUT);
    let relayed = relay_response(client, upstream, &head, head_timeout, quota_guard, None).await?;
    Ok(Served {
        sent: wire.len() as u64,
        received: relayed.bytes,
        keep_alive: relayed.keep_alive,
    })
}

/// Forward an upgrade request (exec start / attach). The request head and its
/// framed body are sent; nothing else from the client reaches Docker until
/// Docker answers `101 Switching Protocols`, after which the connection is a
/// raw stream that Docker no longer parses as HTTP. If Docker declines the
/// upgrade, its response is relayed and the connection is closed.
async fn serve_upgrade(
    client: &mut Client,
    head: RequestHead,
    framing: BodyFraming,
    upstream: &mut Upstream,
) -> io::Result<Served> {
    let mut upstream = upstream.connect().await?;
    upstream.write_all(&head.raw).await?;
    let mut sent = head.raw.len() as u64;
    sent += forward_body(client, &mut upstream, framing).await?;

    let mut upstream_buf = Vec::new();
    let Some(response) = read_response_head(
        &mut upstream,
        &mut upstream_buf,
        None,
        "Docker upgrade response",
    )
    .await?
    else {
        return Ok(Served {
            sent,
            received: 0,
            keep_alive: false,
        });
    };
    let mut received = 0u64;
    if response.status == 101 {
        client.stream.write_all(&response.raw).await?;
        client.stream.write_all(&upstream_buf).await?;
        received += (response.raw.len() + upstream_buf.len()) as u64;
        if !client.buf.is_empty() {
            upstream.write_all(&client.buf).await?;
            sent += client.buf.len() as u64;
            client.buf.clear();
        }
        if client.eof {
            let _ = upstream.shutdown().await;
        }
        let (to_upstream, to_client) =
            copy_bidirectional(&mut client.stream, &mut upstream).await?;
        return Ok(Served {
            sent: sent + to_upstream,
            received: received + to_client,
            keep_alive: false,
        });
    }

    // The upgrade request carried no `Connection: close`, so Docker could keep
    // reading this connection. Half-close it so Docker finishes this response
    // and closes; no further client byte is ever written to it.
    let _ = upstream.shutdown().await;
    let out_head = rewrite_response_head(&response.raw, false);
    client.stream.write_all(&out_head).await?;
    client.stream.write_all(&upstream_buf).await?;
    received += (out_head.len() + upstream_buf.len()) as u64;
    received += tokio::io::copy(&mut upstream, &mut client.stream).await?;
    Ok(Served {
        sent,
        received,
        keep_alive: false,
    })
}

struct Relayed {
    bytes: u64,
    keep_alive: bool,
}

/// Relay exactly one framed response from `upstream` to the client.
///
/// While the response is relayed the client is still read, so pipelined
/// requests are buffered (bounded) for the next loop iteration and a client
/// disconnect is noticed. `ownership`, when present, is released as soon as
/// the client reaches EOF (and the upstream request is then half-closed so
/// Docker cancels it), or once the response completes. `release_after_head`
/// is dropped as soon as the first response head has been read.
async fn relay_response(
    client: &mut Client,
    mut upstream: UnixStream,
    request: &RequestHead,
    head_timeout: Option<Duration>,
    release_after_head: Option<OwnedMutexGuard<()>>,
    ownership: Option<OwnershipGuard>,
) -> io::Result<Relayed> {
    let client_keep_alive = request_wants_keep_alive(request);
    let mut ownership = ownership;
    let mut release_after_head = release_after_head;

    let (mut upstream_read, mut upstream_write) = upstream.split();
    let (mut client_read, mut client_write) = client.stream.split();
    let client_buf = &mut client.buf;
    let client_eof = &mut client.eof;
    let pipeline_overflow = AtomicBool::new(client_buf.len() >= PIPELINE_BUFFER_LIMIT);

    let watch_client = async {
        let mut chunk = [0u8; 8192];
        loop {
            if *client_eof {
                // The client is gone: it cannot keep owning a container, and
                // half-closing the upstream request lets Docker cancel an
                // otherwise idle streaming operation.
                ownership.take();
                let _ = upstream_write.shutdown().await;
                return std::future::pending::<io::Error>().await;
            }
            let discard = client_buf.len() >= PIPELINE_BUFFER_LIMIT;
            if discard {
                pipeline_overflow.store(true, Ordering::Relaxed);
            }
            match client_read.read(&mut chunk).await {
                Ok(0) => *client_eof = true,
                Ok(read) if !discard => client_buf.extend_from_slice(&chunk[..read]),
                Ok(_) => {}
                Err(error) => return error,
            }
        }
    };

    let relay = async {
        let mut upstream_buf = Vec::new();
        let mut written = 0u64;
        loop {
            let response = read_response_head(
                &mut upstream_read,
                &mut upstream_buf,
                head_timeout,
                "Docker response",
            )
            .await?;
            release_after_head.take();
            let Some(response) = response else {
                // Docker closed without answering (for example a monitor wait
                // cancelled after the client went away). Nothing to frame.
                return Ok::<_, io::Error>(Relayed {
                    bytes: written,
                    keep_alive: false,
                });
            };
            if (100..200).contains(&response.status) && response.status != 101 {
                // Interim response (e.g. 100 Continue); the final one follows.
                client_write.write_all(&response.raw).await?;
                written += response.raw.len() as u64;
                continue;
            }
            let framing = response_framing(request, &response);
            let keep_alive = client_keep_alive
                && response.version == 1
                && framing != ResponseFraming::CloseDelimited;
            let out_head = rewrite_response_head(&response.raw, keep_alive);
            client_write.write_all(&out_head).await?;
            written += out_head.len() as u64;
            written += match framing {
                ResponseFraming::Length(length) => {
                    forward_exact(
                        &mut upstream_read,
                        &mut upstream_buf,
                        &mut client_write,
                        length,
                        None,
                    )
                    .await?
                }
                ResponseFraming::Chunked => {
                    forward_chunked(
                        &mut upstream_read,
                        &mut upstream_buf,
                        &mut client_write,
                        None,
                    )
                    .await?
                }
                ResponseFraming::CloseDelimited => {
                    client_write.write_all(&upstream_buf).await?;
                    let buffered = upstream_buf.len() as u64;
                    upstream_buf.clear();
                    buffered + tokio::io::copy(&mut upstream_read, &mut client_write).await?
                }
            };
            return Ok(Relayed {
                bytes: written,
                keep_alive,
            });
        }
    };

    tokio::pin!(watch_client);
    tokio::pin!(relay);
    let result = tokio::select! {
        relayed = &mut relay => relayed,
        error = &mut watch_client => Err(error),
    };
    match result {
        Ok(mut relayed) => {
            if pipeline_overflow.load(Ordering::Relaxed) {
                relayed.keep_alive = false;
            }
            Ok(relayed)
        }
        Err(error) => Err(error),
    }
}

/// Read the next request head. `Ok(None)` means the connection should end
/// (clean EOF, idle timeout, or an error response was already written).
async fn read_request_head(client: &mut Client, first: bool) -> io::Result<Option<RequestHead>> {
    let head_len = loop {
        if let Some(pos) = find_head_end(&client.buf) {
            if pos > MAX_HEAD_BYTES {
                write_simple_error(&mut client.stream, 431, "request head too large").await?;
                return Ok(None);
            }
            break pos;
        }
        if client.buf.len() >= MAX_HEAD_BYTES {
            write_simple_error(&mut client.stream, 431, "request head too large").await?;
            return Ok(None);
        }
        if client.eof {
            return Ok(None);
        }
        let idle = !first && client.buf.is_empty();
        let timeout = if idle { IDLE_TIMEOUT } else { READ_TIMEOUT };
        match client
            .fill(Some(timeout), "timed out reading request head")
            .await
        {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(error) if idle && error.kind() == io::ErrorKind::TimedOut => return Ok(None),
            Err(error) => return Err(error),
        }
    };

    let raw: Vec<u8> = client.buf.drain(..head_len).collect();
    match parse_request_head(raw) {
        Ok(head) => Ok(Some(head)),
        Err(error) => {
            tracing::warn!(%error, "malformed request on Docker proxy connection");
            write_simple_error(&mut client.stream, 400, "malformed HTTP request head").await?;
            Ok(None)
        }
    }
}

fn parse_request_head(raw: Vec<u8>) -> io::Result<RequestHead> {
    let invalid = |reason: &'static str| io::Error::new(io::ErrorKind::InvalidData, reason);
    let mut parsed_headers = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut parsed_headers);
    let parsed = request
        .parse(&raw)
        .map_err(|_| invalid("malformed HTTP request head"))?;
    // The parser must consume exactly the bytes up to the first CRLFCRLF. A
    // shorter parse (for example bare-LF line endings) would leave bytes that
    // a different parser could read as another request.
    match parsed {
        httparse::Status::Complete(len) if len == raw.len() => {}
        _ => return Err(invalid("ambiguous HTTP request head")),
    }
    let version = request
        .version
        .ok_or_else(|| invalid("missing HTTP request version"))?;
    let method = request
        .method
        .ok_or_else(|| invalid("missing HTTP method"))?
        .to_string();
    let path = request
        .path
        .ok_or_else(|| invalid("missing HTTP path"))?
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
    Ok(RequestHead {
        method,
        path,
        version,
        headers,
        raw,
    })
}

fn request_body_framing(head: &RequestHead) -> Result<BodyFraming, &'static str> {
    let transfer_encodings = header_values(&head.headers, "transfer-encoding");
    let content_lengths = header_values(&head.headers, "content-length");
    if !transfer_encodings.is_empty() && !content_lengths.is_empty() {
        return Err("conflicting transfer-encoding and content-length");
    }
    if transfer_encodings.len() > 1 || content_lengths.len() > 1 {
        return Err("duplicate body framing headers");
    }
    if let Some(transfer_encoding) = transfer_encodings.first() {
        if !transfer_encoding.trim().eq_ignore_ascii_case("chunked") {
            return Err("unsupported transfer encoding");
        }
        return Ok(BodyFraming::Chunked);
    }
    match content_lengths.first() {
        Some(value) => parse_content_length(value)
            .map(BodyFraming::Length)
            .ok_or("invalid content-length"),
        None => Ok(BodyFraming::Length(0)),
    }
}

fn parse_content_length(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse::<u64>().ok()
}

fn request_wants_keep_alive(head: &RequestHead) -> bool {
    head.version == 1
        && !header_values(&head.headers, "connection")
            .iter()
            .flat_map(|value| value.split(','))
            .any(|token| token.trim().eq_ignore_ascii_case("close"))
}

async fn forward_body(
    client: &mut Client,
    upstream: &mut UnixStream,
    framing: BodyFraming,
) -> io::Result<u64> {
    match framing {
        BodyFraming::Length(length) => {
            forward_exact(&mut client.stream, &mut client.buf, upstream, length, None).await
        }
        BodyFraming::Chunked => {
            forward_chunked(&mut client.stream, &mut client.buf, upstream, None).await
        }
    }
}

async fn fill_buf<R: AsyncRead + Unpin>(
    src: &mut R,
    buf: &mut Vec<u8>,
    timeout: Option<Duration>,
    what: &'static str,
) -> io::Result<usize> {
    let mut chunk = [0u8; 8192];
    let read = match timeout {
        Some(timeout) => tokio::time::timeout(timeout, src.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, what))??,
        None => src.read(&mut chunk).await?,
    };
    buf.extend_from_slice(&chunk[..read]);
    Ok(read)
}

/// Copy exactly `length` bytes, first from `buf` (already read from `src`),
/// then from `src`. Bytes beyond `length` stay in `buf`.
async fn forward_exact<R, W>(
    src: &mut R,
    buf: &mut Vec<u8>,
    dst: &mut W,
    length: u64,
    timeout: Option<Duration>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut remaining = length;
    loop {
        if remaining > 0 && !buf.is_empty() {
            let take = remaining.min(buf.len() as u64) as usize;
            dst.write_all(&buf[..take]).await?;
            buf.drain(..take);
            remaining -= take as u64;
        }
        if remaining == 0 {
            return Ok(length);
        }
        if fill_buf(src, buf, timeout, "timed out reading message body").await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed inside message body",
            ));
        }
    }
}

/// Copy one chunked body through its terminating chunk and trailer section,
/// validating the framing. Bytes after the body stay in `buf`.
async fn forward_chunked<R, W>(
    src: &mut R,
    buf: &mut Vec<u8>,
    dst: &mut W,
    timeout: Option<Duration>,
) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut sent = 0u64;
    loop {
        let line_end = read_framing_line(src, buf, timeout).await?;
        let size = parse_chunk_size(&buf[..line_end])?;
        dst.write_all(&buf[..line_end + 2]).await?;
        sent += (line_end + 2) as u64;
        buf.drain(..line_end + 2);
        if size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let line_end = read_framing_line(src, buf, timeout).await?;
                trailer_bytes += line_end + 2;
                if trailer_bytes > MAX_HEAD_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked trailer section too large",
                    ));
                }
                dst.write_all(&buf[..line_end + 2]).await?;
                sent += (line_end + 2) as u64;
                buf.drain(..line_end + 2);
                if line_end == 0 {
                    return Ok(sent);
                }
            }
        }
        sent += forward_exact(src, buf, dst, size, timeout).await?;
        while buf.len() < 2 {
            if fill_buf(src, buf, timeout, "timed out reading chunked body").await? == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed inside chunked body",
                ));
            }
        }
        if &buf[..2] != b"\r\n" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk missing terminating CRLF",
            ));
        }
        dst.write_all(b"\r\n").await?;
        sent += 2;
        buf.drain(..2);
    }
}

/// Ensure `buf` starts with a complete CRLF-terminated line free of bare CR or
/// LF bytes, and return the offset of its CRLF.
async fn read_framing_line<R: AsyncRead + Unpin>(
    src: &mut R,
    buf: &mut Vec<u8>,
    timeout: Option<Duration>,
) -> io::Result<usize> {
    loop {
        if let Some(end) = find_crlf(buf, 0) {
            if end > MAX_CHUNK_LINE_BYTES {
                break;
            }
            if buf[..end].iter().any(|byte| matches!(byte, b'\r' | b'\n')) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "bare CR or LF in chunked framing",
                ));
            }
            return Ok(end);
        }
        if buf.len() > MAX_CHUNK_LINE_BYTES {
            break;
        }
        if fill_buf(src, buf, timeout, "timed out reading chunked body").await? == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "peer closed inside chunked body",
            ));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "chunked framing line too long",
    ))
}

fn parse_chunk_size(line: &[u8]) -> io::Result<u64> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size");
    let size = line.split(|byte| *byte == b';').next().unwrap_or_default();
    let mut end = size.len();
    while end > 0 && matches!(size[end - 1], b' ' | b'\t') {
        end -= 1;
    }
    let size = &size[..end];
    if size.is_empty() || size.len() > 16 || !size.iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid());
    }
    let text = std::str::from_utf8(size).map_err(|_| invalid())?;
    u64::from_str_radix(text, 16).map_err(|_| invalid())
}

struct ResponseHead {
    raw: Vec<u8>,
    status: u16,
    version: u8,
    headers: Vec<(String, String)>,
}

/// Read one response head from `src` (bytes after it stay in `buf`).
/// `Ok(None)` means Docker closed the connection before sending anything.
async fn read_response_head<R: AsyncRead + Unpin>(
    src: &mut R,
    buf: &mut Vec<u8>,
    timeout: Option<Duration>,
    what: &'static str,
) -> io::Result<Option<ResponseHead>> {
    let head_len = loop {
        if let Some(pos) = find_head_end(buf) {
            break pos;
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Docker response head too large",
            ));
        }
        if fill_buf(src, buf, timeout, "timed out reading Docker response head").await? == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("{what}: Docker closed inside response head"),
            ));
        }
    };
    if head_len > MAX_HEAD_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Docker response head too large",
        ));
    }
    let raw: Vec<u8> = buf.drain(..head_len).collect();
    let mut parsed_headers = [httparse::EMPTY_HEADER; 128];
    let mut response = httparse::Response::new(&mut parsed_headers);
    let malformed = || io::Error::new(io::ErrorKind::InvalidData, "malformed Docker response head");
    match response.parse(&raw).map_err(|_| malformed())? {
        httparse::Status::Complete(len) if len == raw.len() => {}
        _ => return Err(malformed()),
    }
    let status = response.code.ok_or_else(malformed)?;
    let version = response.version.ok_or_else(malformed)?;
    let headers = response
        .headers
        .iter()
        .map(|header| {
            (
                header.name.to_string(),
                String::from_utf8_lossy(header.value).into_owned(),
            )
        })
        .collect();
    Ok(Some(ResponseHead {
        raw,
        status,
        version,
        headers,
    }))
}

fn response_framing(request: &RequestHead, response: &ResponseHead) -> ResponseFraming {
    if response.status == 101 {
        return ResponseFraming::CloseDelimited;
    }
    if request.method == "HEAD"
        || response.status == 204
        || response.status == 304
        || (100..200).contains(&response.status)
    {
        return ResponseFraming::Length(0);
    }
    let transfer_encodings = header_values(&response.headers, "transfer-encoding");
    if !transfer_encodings.is_empty() {
        let last = transfer_encodings
            .iter()
            .flat_map(|value| value.split(','))
            .map(str::trim)
            .rfind(|token| !token.is_empty());
        return if last.is_some_and(|token| token.eq_ignore_ascii_case("chunked")) {
            ResponseFraming::Chunked
        } else {
            ResponseFraming::CloseDelimited
        };
    }
    let content_lengths = header_values(&response.headers, "content-length");
    match content_lengths.as_slice() {
        [value] => parse_content_length(value)
            .map(ResponseFraming::Length)
            .unwrap_or(ResponseFraming::CloseDelimited),
        _ => ResponseFraming::CloseDelimited,
    }
}

/// Drop the hop-by-hop `Connection`/`Keep-Alive` headers Docker sent for its
/// own single-request connection, and announce `Connection: close` to the
/// client only when this client connection will actually be closed. All other
/// header bytes are preserved exactly.
fn rewrite_response_head(raw: &[u8], keep_alive: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 19);
    let mut pos = 0usize;
    let mut status_line = true;
    while let Some(end) = find_crlf(raw, pos) {
        if end == pos {
            break;
        }
        let line = &raw[pos..end];
        let hop_by_hop = !status_line && {
            let name = line.split(|byte| *byte == b':').next().unwrap_or_default();
            let name = name.trim_ascii();
            name.eq_ignore_ascii_case(b"connection") || name.eq_ignore_ascii_case(b"keep-alive")
        };
        if !hop_by_hop {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
        status_line = false;
        pos = end + 2;
    }
    if !keep_alive {
        out.extend_from_slice(b"Connection: close\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

async fn read_create_body(
    client: &mut Client,
    head: &RequestHead,
    framing: BodyFraming,
    max_body: usize,
) -> io::Result<Vec<u8>> {
    if head.method != "POST" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "container create must use POST",
        ));
    }
    match framing {
        BodyFraming::Chunked => {
            let encoded_limit = max_body.saturating_mul(2).saturating_add(64 * 1024);
            loop {
                if let Some((body, consumed)) = decode_chunked(&client.buf, max_body)? {
                    client.buf.drain(..consumed);
                    return Ok(body);
                }
                if client.buf.len() > encoded_limit {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "chunked create body exceeds policy inspection limit",
                    ));
                }
                if client
                    .fill(Some(READ_TIMEOUT), "timed out reading chunked body")
                    .await?
                    == 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client EOF inside chunked body",
                    ));
                }
            }
        }
        BodyFraming::Length(length) => {
            if length > max_body as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "container create body exceeds policy inspection limit",
                ));
            }
            let length = length as usize;
            while client.buf.len() < length {
                if client
                    .fill(Some(READ_TIMEOUT), "timed out reading request body")
                    .await?
                    == 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "client EOF inside request body",
                    ));
                }
            }
            Ok(client.buf.drain(..length).collect())
        }
    }
}

/// True for headers that only describe this hop and must not be forwarded on
/// the single-request upstream connection.
fn is_hop_by_hop_request_header(name: &str) -> bool {
    name.eq_ignore_ascii_case("connection")
        || name.eq_ignore_ascii_case("keep-alive")
        || name.eq_ignore_ascii_case("upgrade")
}

fn reframe_request_head_close(head: &RequestHead) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.{}\r\n", head.method, head.path, head.version).into_bytes();
    for (name, value) in &head.headers {
        if is_hop_by_hop_request_header(name) {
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

fn reframe_request(head: &RequestHead, body: &[u8]) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.{}\r\n", head.method, head.path, head.version).into_bytes();
    for (name, value) in &head.headers {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
            || is_hop_by_hop_request_header(name)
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

/// Map a create body to the application quota key it must be admitted under.
/// `body` must be the body returned by [`enforce_create_policy`], so the image
/// digest read here is the one the policy validated, regardless of how the
/// caller cased the `Image` field.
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
    head.path = target.to_string();
    head.raw = raw;
    Ok(head)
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

/// Reject any request target that is not a plain origin-form path whose
/// segments mean the same thing before and after one round of
/// percent-decoding. workerd sends unversioned, already-canonical paths, so
/// none of these forms are needed by a legitimate client.
fn validate_request_target(target: &str) -> Result<(), &'static str> {
    if !target.starts_with('/') {
        return Err("request target must be an origin-form path");
    }
    if target
        .bytes()
        .any(|byte| !(0x21..=0x7e).contains(&byte) || matches!(byte, b'\\' | b'#'))
    {
        return Err("request target contains a forbidden character");
    }
    let (path, _query) = target.split_once('?').unwrap_or((target, ""));
    for segment in path[1..].split('/') {
        if segment.is_empty() {
            return Err("request target contains an empty path segment");
        }
        if segment == "." || segment == ".." {
            return Err("request target contains a dot path segment");
        }
        let bytes = segment.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' {
                let decoded = match (
                    bytes.get(i + 1).copied().and_then(hex_value),
                    bytes.get(i + 2).copied().and_then(hex_value),
                ) {
                    (Some(hi), Some(lo)) => (hi << 4) | lo,
                    _ => return Err("request target contains a malformed percent escape"),
                };
                if matches!(decoded, b'/' | b'\\' | b'%' | b'.')
                    || !(0x21..=0x7e).contains(&decoded)
                {
                    return Err("request target contains a forbidden percent escape");
                }
                i += 3;
            } else {
                i += 1;
            }
        }
    }
    Ok(())
}

/// A request the agent forwards. Anything not representable here is refused.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// `GET /_ping`, `GET /version`.
    Info,
    /// workerd's `GET /networks/bridge` probe.
    BridgeProbe,
    /// `POST /containers/create?name=<session container>`.
    Create(String),
    /// A lifecycle call on a container owned by this session.
    Container,
}

/// Map a validated request target to the explicit allowlist of Docker calls
/// workerd's container client makes. Every per-container call (and every
/// named create) must name a container in this agent's workerd session.
fn allowed_route(method: &str, target: &str, policy: &PolicyConfig) -> Result<Route, &'static str> {
    const NOT_ALLOWED: &str = "Docker API request is not allowed";
    let segments = versionless_api_decoded_segments(target);
    let segments: Vec<&str> = segments.iter().map(String::as_str).collect();
    match (method, segments.as_slice()) {
        ("GET", ["_ping"]) | ("GET", ["version"]) => Ok(Route::Info),
        ("GET", ["networks", "bridge"]) => Ok(Route::BridgeProbe),
        ("POST", ["containers", "create"]) => {
            let name = create_name_from_query(target)?;
            // Unnamed creates are only used by workerd's snapshot/volume
            // helpers, which depend on endpoints that are not forwarded. A
            // container this proxy cannot address afterwards would only leak.
            let Some(name) = name else {
                return Err("container create requires a session container name");
            };
            if !session_owns_container(&name, policy) {
                return Err("container name does not belong to this session");
            }
            Ok(Route::Create(name))
        }
        ("GET", ["containers", name, "json"])
        | ("POST", ["containers", name, "start" | "stop" | "kill" | "wait"])
        | ("PUT", ["containers", name, "archive"])
        | ("DELETE", ["containers", name]) => {
            if session_owns_container(name, policy) {
                Ok(Route::Container)
            } else {
                Err("container does not belong to this session")
            }
        }
        _ => Err(NOT_ALLOWED),
    }
}

/// Whether `name` is a workerd container (application or `-proxy` sidecar)
/// of this agent's session. Without a configured session nothing is owned.
/// Supervisor session ids are `of-<64 hex>`, all the same length, so one
/// session's `workerd-<session>-` prefix can never match another session.
fn session_owns_container(name: &str, policy: &PolicyConfig) -> bool {
    let Some(session_id) = policy.container_quota_session_id.as_deref() else {
        return false;
    };
    if session_id.is_empty() || !valid_object_name(name) {
        return false;
    }
    name.strip_prefix("workerd-")
        .and_then(|rest| rest.strip_prefix(session_id))
        .and_then(|rest| rest.strip_prefix('-'))
        .is_some_and(|rest| !rest.is_empty() && rest != "proxy")
}

/// The `name` query parameter of a create request, decoded the way Docker
/// decodes form values. Keys are decoded too and a repeated `name` is
/// refused, so the name checked here is the only name Docker can see.
fn create_name_from_query(target: &str) -> Result<Option<String>, &'static str> {
    let query = target.split_once('?').map_or("", |(_, query)| query);
    let mut name = None;
    for pair in query.split('&').filter(|pair| !pair.is_empty()) {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if form_decode(key) != "name" {
            continue;
        }
        if name.is_some() {
            return Err("container create has a repeated name parameter");
        }
        name = Some(form_decode(value));
    }
    Ok(name)
}

fn form_decode(input: &str) -> String {
    percent_decode_once(&input.replace('+', " "))
}

/// The rewritten bridge probe target, keeping any API version prefix.
fn bridge_probe_target(target: &str, network: &str) -> String {
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let prefix = path
        .strip_suffix("/networks/bridge")
        .unwrap_or_default()
        .to_string();
    match query {
        Some(query) => format!("{prefix}/networks/{network}?{query}"),
        None => format!("{prefix}/networks/{network}"),
    }
}

fn versionless_api_segments(path: &str) -> Vec<&str> {
    let path_only = path.split_once('?').map_or(path, |(path, _)| path);
    let mut segments: Vec<&str> = path_only
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if segments
        .first()
        .is_some_and(|first| api_version_segment(first))
    {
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
    if segments
        .first()
        .is_some_and(|first| api_version_segment(first))
    {
        segments.remove(0);
    }
    segments
}

fn api_version_segment(segment: &str) -> bool {
    segment.starts_with('v')
        && segment.len() > 1
        && segment[1..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'.')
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

    const SESSION: &str = "of-session";

    fn policy() -> PolicyConfig {
        PolicyConfig::new(
            "runsc".to_string(),
            BTreeSet::from(["sha256:".to_string() + &"a".repeat(64)]),
            1_000_000_000,
            256 * 1024 * 1024,
        )
        .with_container_instance_quotas(std::collections::BTreeMap::new(), SESSION.to_string())
    }

    /// A canonical workerd application container name in [`SESSION`].
    fn app() -> String {
        format!("workerd-{SESSION}-key-{}", "b".repeat(64))
    }

    #[test]
    fn request_target_validation_rejects_non_canonical_forms() {
        for target in [
            "/_ping",
            "/v1.45/containers/create?name=x",
            "/containers/%63reate",
            "/containers/x/archive?path=%2Fetc",
            "/containers/x/kill?signal=SIGKILL",
        ] {
            assert_eq!(validate_request_target(target), Ok(()), "{target}");
        }
        for target in [
            "",
            "*",
            "containers/create",
            "http://x/containers/create",
            "//containers/create",
            "/containers//create",
            "/containers/create/",
            "/./containers/create",
            "/a/../containers/create",
            "/containers/.",
            "/containers%2Fcreate",
            "/containers%2fcreate",
            "/containers%5Ccreate",
            "/containers/x%00",
            "/containers/x%0a",
            "/containers/x%7f",
            "/containers/%2E%2E/create",
            "/containers/x%25",
            "/containers/x%",
            "/containers/x%4",
            "/containers/x%zz",
            "/containers/x%E2%80%8B",
            "/containers\\create",
            "/containers/x\u{7f}",
            "/containers/x#frag",
            "/containers/\u{e9}",
        ] {
            assert!(validate_request_target(target).is_err(), "{target:?}");
        }
    }

    #[test]
    fn allowlist_matches_only_workerd_calls_on_session_containers() {
        let policy = policy();
        let app = app();
        let proxy = format!("{app}-proxy");
        for (method, target) in [
            ("GET", "/_ping".to_string()),
            ("GET", "/v1.45/_ping".to_string()),
            ("GET", "/version".to_string()),
            ("GET", "/networks/bridge".to_string()),
            ("GET", "/v1.45/networks/bridge".to_string()),
            ("POST", format!("/containers/create?name={app}")),
            ("POST", format!("/v1.45/containers/create?name={proxy}")),
            ("GET", format!("/containers/{app}/json")),
            ("POST", format!("/containers/{app}/start")),
            ("POST", format!("/containers/{app}/stop")),
            ("POST", format!("/containers/{app}/kill?signal=SIGTERM")),
            ("POST", format!("/containers/{app}/wait?condition=removed")),
            ("PUT", format!("/containers/{app}/archive?path=%2Fetc")),
            ("DELETE", format!("/containers/{proxy}?force=true")),
            ("DELETE", format!("/v1.45/containers/{app}")),
        ] {
            assert!(
                allowed_route(method, &target, &policy).is_ok(),
                "{method} {target}"
            );
        }
        let foreign = format!("workerd-of-other-key-{}", "b".repeat(64));
        for (method, target) in [
            ("GET", "/info".to_string()),
            ("HEAD", "/_ping".to_string()),
            ("POST", "/_ping".to_string()),
            ("GET", "/containers/json".to_string()),
            ("POST", "/containers/create".to_string()),
            ("POST", "/containers/create?name=app".to_string()),
            ("POST", format!("/containers/create?name={foreign}")),
            ("POST", format!("/containers/create?name={app}&name={app}")),
            ("POST", format!("/containers/create?na%6De=x&name={app}")),
            (
                "POST",
                format!("/containers/create?name=workerd-{SESSION}-"),
            ),
            (
                "POST",
                format!("/containers/create?name=workerd-{SESSION}-proxy"),
            ),
            ("PUT", format!("/containers/create?name={app}")),
            ("POST", format!("/containers/{foreign}/start")),
            ("POST", "/containers/app/start".to_string()),
            ("POST", format!("/containers/{app}/exec")),
            ("POST", format!("/containers/{app}/update")),
            ("POST", format!("/containers/{app}/attach")),
            ("GET", format!("/containers/{app}/logs")),
            ("GET", format!("/containers/{app}/archive?path=%2F")),
            ("POST", format!("/containers/{app}/rename?name=x")),
            ("GET", format!("/containers/{app}/json/extra")),
            ("POST", "/exec/abc/start".to_string()),
            ("POST", "/networks/create".to_string()),
            ("GET", "/networks/host".to_string()),
            ("POST", "/networks/bridge/connect".to_string()),
            ("POST", "/images/create?fromImage=x".to_string()),
            ("DELETE", "/images/x".to_string()),
            ("POST", "/volumes/create".to_string()),
            ("POST", "/plugins/pull".to_string()),
            ("POST", "/swarm/init".to_string()),
            ("POST", "/system/prune".to_string()),
            ("POST", "/commit?container=x".to_string()),
            ("POST", "/build".to_string()),
        ] {
            assert!(
                allowed_route(method, &target, &policy).is_err(),
                "{method} {target}"
            );
        }
        // Without a configured session no container is addressable.
        let unscoped = PolicyConfig::new(
            "runsc".to_string(),
            BTreeSet::from(["sha256:".to_string() + &"a".repeat(64)]),
            1_000_000_000,
            256 * 1024 * 1024,
        );
        assert!(allowed_route("POST", &format!("/containers/{app}/start"), &unscoped).is_err());
        assert!(allowed_route("GET", "/_ping", &unscoped).is_ok());
    }

    #[test]
    fn bridge_probe_target_keeps_version_prefix_and_query() {
        let network = format!("of-{}", "a".repeat(64));
        assert_eq!(
            bridge_probe_target("/networks/bridge", &network),
            format!("/networks/{network}")
        );
        assert_eq!(
            bridge_probe_target("/v1.45/networks/bridge?verbose=true", &network),
            format!("/v1.45/networks/{network}?verbose=true")
        );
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
            raw: raw.to_vec(),
        };
        let network = format!("of-{}", "a".repeat(64));
        let rewritten = rewrite_request_target(head, &format!("/networks/{network}")).unwrap();
        let text = String::from_utf8(rewritten.raw).unwrap();
        assert!(text.starts_with(&format!("GET /networks/{network} HTTP/1.1\r\n")));
        assert!(text.contains("X-Test: keep"));
        assert!(text.ends_with("trailing"));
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
        governed_create_request_with_image_field(session, key, actor, digest, "Image")
    }

    fn governed_create_request_with_image_field(
        session: &str,
        key: &str,
        actor: &str,
        digest: &str,
        image_field: &str,
    ) -> Vec<u8> {
        let name = format!("workerd-{session}-{key}-{actor}");
        let body = format!(
            "{{\"{image_field}\":\"registry.example/app@{digest}\",\"HostConfig\":{{\"NetworkMode\":\"container:{name}-proxy\",\"NanoCpus\":0,\"Memory\":0}}}}"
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

    #[test]
    fn case_variant_image_field_still_maps_quota_identity() {
        let (session, key, actor, digest) = quota_test_shape();
        let policy = quota_policy(&session, &key, &digest, 1);
        let name = format!("workerd-{session}-{key}-{actor}");
        for field in ["image", "IMAGE", "iMaGe"] {
            let request =
                governed_create_request_with_image_field(&session, &key, &actor, &digest, field);
            let text = String::from_utf8(request).unwrap();
            let body = text.split("\r\n\r\n").nth(1).unwrap().as_bytes();
            let rewritten = enforce_create_policy(body, Some(&name), &policy).unwrap();
            assert_eq!(
                quota_key_for_create(&rewritten, Some(&name), &policy).unwrap(),
                Some(key.clone()),
                "field {field} must resolve the quota-governed application"
            );
        }
    }

    #[tokio::test]
    async fn quota_exhaustion_rejects_create_before_reaching_upstream() {
        assert_quota_exhausted_for_image_field("Image").await;
    }

    #[tokio::test]
    async fn case_variant_image_field_quota_exhaustion_rejects_before_upstream() {
        // Regression for a create body that spells the Image field in another
        // case: the quota must still be applied to the governed digest.
        assert_quota_exhausted_for_image_field("image").await;
    }

    async fn assert_quota_exhausted_for_image_field(image_field: &str) {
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
            .write_all(&governed_create_request_with_image_field(
                &session,
                &key,
                &actor,
                &digest,
                image_field,
            ))
            .await
            .unwrap();
        let mut response = Vec::new();
        while client.read_buf(&mut response).await.unwrap() > 0 {}
        let response = String::from_utf8(response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 429"),
            "field {image_field} must be bounded by the quota, got: {response}"
        );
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

    /// Send one request through the policy proxy. Returns the client-visible
    /// response and every byte that reached the upstream Docker socket. When
    /// `upstream_response` is set the fake Docker answers with it after the
    /// request head (and body, if any) arrived.
    async fn proxy_once(
        policy: PolicyConfig,
        request: Vec<u8>,
        upstream_response: Option<&'static [u8]>,
    ) -> (String, Vec<u8>) {
        let ownership = OwnershipTracker::default();
        let (agent_client, mut client) = UnixStream::pair().unwrap();
        let (agent_upstream, mut upstream) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move {
            proxy_with_policy(
                agent_client,
                agent_upstream,
                &policy,
                &ownership,
                PathBuf::from("/nonexistent-docker.sock"),
                Duration::from_millis(10),
            )
            .await
        });
        client.write_all(&request).await.unwrap();
        let mut forwarded = Vec::new();
        if let Some(response) = upstream_response {
            loop {
                let mut chunk = [0u8; 4096];
                match tokio::time::timeout(Duration::from_millis(250), upstream.read(&mut chunk))
                    .await
                {
                    Ok(Ok(0)) => break,
                    Ok(Ok(read)) => forwarded.extend_from_slice(&chunk[..read]),
                    Ok(Err(error)) => panic!("upstream read failed: {error}"),
                    Err(_) if !forwarded.is_empty() => break,
                    Err(_) => panic!("request was not forwarded upstream"),
                }
            }
            upstream.write_all(response).await.unwrap();
            drop(upstream);
        } else {
            let mut byte = [0u8; 1];
            match tokio::time::timeout(Duration::from_millis(30), upstream.read(&mut byte)).await {
                Err(_) | Ok(Ok(0)) => {}
                Ok(Ok(read)) => forwarded.extend_from_slice(&byte[..read]),
                Ok(Err(error)) => panic!("upstream probe failed: {error}"),
            }
        }
        client.shutdown().await.unwrap();
        let mut response = Vec::new();
        while client.read_buf(&mut response).await.unwrap() > 0 {}
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        (String::from_utf8(response).unwrap(), forwarded)
    }

    fn request(method: &str, target: &str, body: &str) -> Vec<u8> {
        format!(
            "{method} {target} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[tokio::test]
    async fn disallowed_or_non_canonical_requests_never_reach_upstream() {
        let app = app();
        let foreign = format!("workerd-of-other-key-{}", "b".repeat(64));
        let create_body = format!(
            "{{\"Image\":\"registry.example/app@sha256:{}\",\"HostConfig\":{{}}}}",
            "a".repeat(64)
        );
        let cases: Vec<(&str, String, &str, u16)> = vec![
            ("POST", "/containers%2Fcreate".into(), &create_body, 400),
            (
                "POST",
                "/v1.45/containers%2fcreate".into(),
                &create_body,
                400,
            ),
            (
                "POST",
                "http://x/containers/create".into(),
                &create_body,
                400,
            ),
            ("POST", "//containers/create".into(), &create_body, 400),
            ("POST", "/./containers/create".into(), &create_body, 400),
            ("POST", "/a/../containers/create".into(), &create_body, 400),
            ("POST", "/networks%2Fcreate".into(), "{}", 400),
            ("DELETE", "/images%2Fx".into(), "", 400),
            ("POST", format!("/containers/{app}%00/start"), "", 400),
            ("POST", "/containers/x/update".into(), "{}", 403),
            ("POST", format!("/containers/{app}/update"), "{}", 403),
            ("POST", "/containers/x/exec".into(), "{}", 403),
            ("POST", format!("/containers/{app}/exec"), "{}", 403),
            ("PUT", "/containers/x/archive?path=%2Fetc".into(), "", 403),
            (
                "GET",
                format!("/containers/{app}/archive?path=%2F"),
                "",
                403,
            ),
            ("GET", "/containers/json".into(), "", 403),
            ("POST", "/volumes/create".into(), "{}", 403),
            ("POST", "/plugins/pull".into(), "[]", 403),
            ("POST", "/swarm/init".into(), "{}", 403),
            ("POST", "/system/prune".into(), "", 403),
            ("POST", "/networks/create".into(), "{}", 403),
            (
                "POST",
                "/v1.43/images/create?fromImage=registry.example/private".into(),
                "",
                403,
            ),
            ("POST", "/containers/create".into(), &create_body, 403),
            (
                "POST",
                format!("/containers/create?name={foreign}"),
                &create_body,
                403,
            ),
            ("POST", format!("/containers/{foreign}/start"), "", 403),
            (
                "DELETE",
                format!("/containers/{foreign}?force=true"),
                "",
                403,
            ),
            ("GET", format!("/containers/{foreign}/json"), "", 403),
        ];
        for (method, target, body, status) in cases {
            let (response, forwarded) =
                proxy_once(policy(), request(method, &target, body), None).await;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{method} {target}: {response}"
            );
            assert!(
                forwarded.is_empty(),
                "{method} {target} forwarded {} byte(s) upstream",
                forwarded.len()
            );
        }
    }

    #[tokio::test]
    async fn workerd_container_calls_are_forwarded() {
        let app = app();
        let proxy = format!("{app}-proxy");
        let create_body = format!(
            "{{\"Image\":\"registry.example/app@sha256:{}\",\"HostConfig\":{{\"NetworkMode\":\"container:{proxy}\"}}}}",
            "a".repeat(64)
        );
        let cases: Vec<(&str, String, String)> = vec![
            ("GET", "/_ping".into(), String::new()),
            ("GET", "/v1.45/version".into(), String::new()),
            ("GET", "/networks/bridge".into(), String::new()),
            (
                "POST",
                format!("/containers/create?name={app}"),
                create_body,
            ),
            ("GET", format!("/containers/{app}/json"), String::new()),
            ("POST", format!("/containers/{app}/start"), String::new()),
            ("POST", format!("/containers/{app}/stop"), String::new()),
            (
                "POST",
                format!("/containers/{app}/kill?signal=SIGKILL"),
                String::new(),
            ),
            (
                "POST",
                format!("/containers/{app}/wait?condition=not-running"),
                String::new(),
            ),
            (
                "PUT",
                format!("/containers/{app}/archive?path=%2Fetc"),
                "tar".into(),
            ),
            (
                "DELETE",
                format!("/containers/{proxy}?force=true"),
                String::new(),
            ),
        ];
        for (method, target, body) in cases {
            let (response, forwarded) = proxy_once(
                policy(),
                request(method, &target, &body),
                Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"),
            )
            .await;
            assert!(
                response.starts_with("HTTP/1.1 200 OK\r\n"),
                "{method} {target}: {response}"
            );
            let forwarded = String::from_utf8(forwarded).unwrap();
            assert!(
                forwarded.starts_with(&format!("{method} {target} HTTP/1.1\r\n")),
                "{method} {target} forwarded as: {forwarded}"
            );
        }
    }

    #[tokio::test]
    async fn versioned_bridge_probe_is_scoped_to_the_tenant_network() {
        let network = format!("of-{}", "a".repeat(64));
        let (response, forwarded) = proxy_once(
            policy().with_tenant_network(network.clone()),
            request("GET", "/v1.45/networks/bridge", ""),
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"),
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK\r\n"), "{response}");
        let forwarded = String::from_utf8(forwarded).unwrap();
        assert!(
            forwarded.starts_with(&format!("GET /v1.45/networks/{network} HTTP/1.1\r\n")),
            "{forwarded}"
        );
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
                format!(
                    "POST /containers/{}/wait HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                    app()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(upstream.read_buf(&mut head).await.unwrap() > 0);
        }
        for _ in 0..100 {
            if ownership.is_owned(&app()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(ownership.is_owned(&app()));

        client.shutdown().await.unwrap();
        drop(upstream);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(!ownership.is_owned(&app()));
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
                format!(
                    "POST /containers/{}/wait HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                    app()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(upstream.read_buf(&mut head).await.unwrap() > 0);
        }
        for _ in 0..100 {
            if ownership.is_owned(&app()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(ownership.is_owned(&app()));

        client.shutdown().await.unwrap();
        for _ in 0..100 {
            if !ownership.is_owned(&app()) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(
            !ownership.is_owned(&app()),
            "ownership must follow client EOF even while upstream Docker wait remains open"
        );

        drop(upstream);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn client_eof_halfcloses_upstream_for_non_monitor_streaming_request() {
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
                format!(
                    "POST /containers/{}/wait?condition=not-running HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                    app()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(upstream.read_buf(&mut head).await.unwrap() > 0);
        }

        client.shutdown().await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_millis(500), upstream.read(&mut byte))
            .await
            .expect("client EOF must half-close the upstream request")
            .unwrap();
        assert_eq!(read, 0);

        drop(upstream);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn pipeline_overflow_still_observes_client_eof() {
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
                format!(
                    "POST /containers/{}/wait?condition=not-running HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
                    app()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            assert!(upstream.read_buf(&mut head).await.unwrap() > 0);
        }

        let chunk = vec![b'x'; 8192];
        for _ in 0..=(PIPELINE_BUFFER_LIMIT / chunk.len()) {
            client.write_all(&chunk).await.unwrap();
        }
        client.shutdown().await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_millis(500), upstream.read(&mut byte))
            .await
            .expect("client EOF must be observed after pipeline overflow")
            .unwrap();
        assert_eq!(read, 0);

        drop(upstream);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }
}
