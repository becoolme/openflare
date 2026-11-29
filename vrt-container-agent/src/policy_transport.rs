//! Minimal HTTP/1 request-boundary handling for create policy enforcement.
//!
//! This is not a general HTTP proxy. It reads one request head, fully buffers
//! only `/containers/create` bodies (bounded), and then returns the connection
//! to transparent byte forwarding. Response traffic, upgrades, pipelined
//! trailing bytes, and non-create request bodies are never interpreted.

use std::io;
use std::time::Duration;

use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::policy::{enforce_create_policy, PolicyConfig, PolicyError};
use crate::reaper::{valid_activity_base, OwnershipTracker};

const MAX_HEAD_BYTES: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn proxy_with_policy(
    mut client: UnixStream,
    mut upstream: UnixStream,
    policy: &PolicyConfig,
    ownership: &OwnershipTracker,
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

    let Some(create_name) = create_name_from_path(&head.path) else {
        upstream.write_all(&head.raw).await?;
        // An application may open one long-lived monitor RPC after a
        // successful start/adoption. Ownership of that exact connection is a
        // truthful lifecycle signal; `/wait?condition=removed` cleanup probes
        // and malformed/alias names are deliberately not ownership.
        if head.method == "POST" {
            if let Some(container_name) = monitor_wait_name(&head.path) {
                let _guard = ownership.acquire(&container_name);
                return copy_bidirectional(&mut client, &mut upstream).await;
            }
        }
        return copy_bidirectional(&mut client, &mut upstream).await;
    };

    let framed = read_create_body(&mut client, head, policy.max_create_body_bytes).await?;
    let rewritten = match enforce_create_policy(&framed.body, create_name.as_deref(), policy) {
        Ok(body) => body,
        Err(error) => {
            tracing::warn!(reason = %error.reason, "container create rejected by policy");
            write_policy_error(&mut client, &error).await?;
            return Ok((0, 0));
        }
    };

    if rewritten == framed.body {
        upstream.write_all(&framed.original_wire).await?;
    } else {
        upstream
            .write_all(&reframe_request(&framed.head, &rewritten))
            .await?;
    }
    upstream.write_all(&framed.trailing).await?;
    copy_bidirectional(&mut client, &mut upstream).await
}

struct RequestHead {
    method: String,
    path: String,
    version: u8,
    headers: Vec<(String, String)>,
    head_len: usize,
    raw: Vec<u8>,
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

struct FramedCreateRequest {
    head: RequestHead,
    body: Vec<u8>,
    /// Original bytes from the start of the request through the end of the
    /// complete body framing. Used when policy makes no semantic rewrite.
    original_wire: Vec<u8>,
    /// Bytes already read after the body (normally HTTP pipelining). They are
    /// opaque and must be forwarded unchanged.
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
    let mut original_wire = head.raw[..head.head_len].to_vec();
    original_wire.extend_from_slice(&rest[..content_length]);
    Ok(FramedCreateRequest {
        head,
        body,
        original_wire,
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
                let mut original_wire = head.raw[..head.head_len].to_vec();
                original_wire.extend_from_slice(&rest[..consumed]);
                return Ok(FramedCreateRequest {
                    head,
                    body,
                    original_wire,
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

fn reframe_request(head: &RequestHead, body: &[u8]) -> Vec<u8> {
    let mut out = format!("{} {} HTTP/1.{}\r\n", head.method, head.path, head.version).into_bytes();
    for (name, value) in &head.headers {
        if name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    out.extend_from_slice(body);
    out
}

fn create_name_from_path(path: &str) -> Option<Option<String>> {
    let (path_only, query) = path.split_once('?').unwrap_or((path, ""));
    let is_create = path_only == "/containers/create"
        || (path_only.starts_with("/v")
            && path_only.ends_with("/containers/create")
            && path_only[2..path_only.len() - "/containers/create".len()]
                .bytes()
                .all(|byte| byte.is_ascii_digit() || byte == b'.'));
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

fn network_api_path(path: &str) -> bool {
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
    segments.first().is_some_and(|first| *first == "networks")
}

fn monitor_wait_name(path: &str) -> Option<String> {
    let (path_only, query) = path.split_once('?').unwrap_or((path, ""));
    // Cleanup uses `/wait?condition=removed` and is control-plane deletion
    // evidence, not ownership. Only the exact bare monitor wait qualifies.
    if !query.is_empty() {
        return None;
    }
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
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    };
    let escaped = reason.replace('\\', "\\\\").replace('"', "\\\"");
    let body = format!("{{\"message\":\"vrt-container-agent: {escaped}\"}}");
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
        assert!(network_api_path("/v1.43/networks/br-0123456789ab/connect"));
        assert!(network_api_path("/networks/bridge"));
        assert!(!network_api_path("/containers/create"));
        assert!(!network_api_path("/volumes/create"));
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
        let network = format!("vrt-{}", "a".repeat(64));
        let rewritten = rewrite_request_target(head, &format!("/networks/{network}")).unwrap();
        let text = String::from_utf8(rewritten.raw).unwrap();
        assert!(text.starts_with(&format!("GET /networks/{network} HTTP/1.1\r\n")));
        assert!(text.contains("X-Test: keep"));
        assert!(text.ends_with("trailing"));
    }

    #[tokio::test]
    async fn network_mutation_is_rejected_before_reaching_upstream() {
        let ownership = OwnershipTracker::default();
        let (agent_client, mut client) = UnixStream::pair().unwrap();
        let (agent_upstream, _upstream) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move {
            proxy_with_policy(agent_client, agent_upstream, &policy(), &ownership).await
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
            async move { proxy_with_policy(agent_client, agent_upstream, &policy(), &ownership).await }
        });
        client
            .write_all(b"POST /containers/app/wait HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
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
}
