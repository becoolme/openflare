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

const MAX_HEAD_BYTES: usize = 64 * 1024;
const READ_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn proxy_with_policy(
    mut client: UnixStream,
    mut upstream: UnixStream,
    policy: &PolicyConfig,
) -> io::Result<(u64, u64)> {
    let head = match read_request_head(&mut client).await? {
        Some(head) => head,
        None => return Ok((0, 0)),
    };

    let Some(create_name) = create_name_from_path(&head.path) else {
        upstream.write_all(&head.raw).await?;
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
